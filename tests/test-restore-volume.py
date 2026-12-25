#!/usr/bin/env python3
"""Guards for restoring one Longhorn volume (scripts/restore-volume.py), against a
fake kubectl: the backup comes back as a new claim beside the live one through a
snapshot whose deletion policy is Retain, so cleaning up never deletes the
backup; --from picks an older backup; the snapshot objects are removed once the
data is restored; an existing restored claim, a volume that is not Longhorn's and
a volume without backups are refused, and nothing is applied for them."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
FAKE = textwrap.dedent("""\
    #!/usr/bin/env python3
    import json, os, sys
    state = json.load(open(os.environ["FAKE_STATE"]))
    args = [a for a in sys.argv[1:] if not a.startswith("--request-timeout")]
    with open(os.environ["FAKE_LOG"], "a") as log:
        log.write(" ".join(args) + "\\n")
    def out(value):
        print(json.dumps(value)); sys.exit(0)
    if args[:2] == ["get", "pvc"]:
        claim = state["pvcs"].get(args[4] + "/" + args[2])
        if claim is None: sys.exit(1)
        out(claim)
    if args[:2] == ["get", "pv"]: out(state["pvs"][args[2]])
    if args[:2] == ["get", "backups.longhorn.io"]: out({"items": state["backups"]})
    if args[:2] == ["get", "volumes.longhorn.io"]: out({"status": {"restoreRequired": False, "state": "detached"}})
    if args[:2] == ["get", "deployments"]: out({"items": state.get("deployments", [])})
    if args[:2] == ["get", "statefulsets"]: out({"items": state.get("statefulsets", [])})
    if args[:2] == ["get", "pods"]: out({"items": state.get("pods", [])})
    if args[:3] == ["apply", "-f", "-"]:
        applied = json.load(sys.stdin)
        open(os.environ["FAKE_APPLIED"], "w").write(json.dumps(applied))
        items = applied["items"] if applied.get("kind") == "List" else [applied]
        for item in items:
            if item["kind"] == "PersistentVolumeClaim":
                key = item["metadata"]["namespace"] + "/" + item["metadata"]["name"]
                state["pvcs"][key] = {"spec": {"volumeName": item["spec"].get("volumeName", "pvc-new")}, "status": {"phase": "Bound"}}
        json.dump(state, open(os.environ["FAKE_STATE"], "w"))
        sys.exit(0)
    if args[0] in ("delete", "patch", "scale"): sys.exit(0)
    sys.exit(1)
""")


def backup(name, created, volume="pvc-live"):
    return {"metadata": {"name": name}, "status": {"volumeName": volume, "state": "Completed",
                                                   "backupCreatedAt": created, "size": str(2**30)}}


class RestoreVolume(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.directory / "kubectl").write_text(FAKE)
        (self.directory / "kubectl").chmod(0o755)
        self.state = {"pvcs": {"infra/data": {"spec": {"volumeName": "pvc-live", "storageClassName": "longhorn",
                                                       "accessModes": ["ReadWriteOnce"]},
                                              "status": {"phase": "Bound", "capacity": {"storage": "10Gi"}}}},
                      "pvs": {"pvc-live": {"spec": {"csi": {"driver": "driver.longhorn.io"}}}},
                      "backups": [backup("backup-old", "2026-12-07T05:00:41Z"), backup("backup-new", "2026-12-08T05:00:43Z"),
                                  backup("backup-other", "2026-12-08T05:01:00Z", volume="pvc-other")]}

    def run_command(self, *args):
        (self.directory / "state.json").write_text(json.dumps(self.state))
        env = {**os.environ, "PATH": f"{self.directory}:{os.environ['PATH']}", "FAKE_STATE": str(self.directory / "state.json"),
               "FAKE_LOG": str(self.directory / "log"), "FAKE_APPLIED": str(self.directory / "applied.json")}
        return subprocess.run([sys.executable, str(ROOT / "scripts/restore-volume.py"), *args], capture_output=True, text=True,
                              env=env, timeout=60)

    def applied(self):
        path = self.directory / "applied.json"
        return {item["kind"]: item for item in json.loads(path.read_text())["items"]} if path.exists() else None

    def test_the_backup_comes_back_beside_the_live_claim_and_is_kept(self):
        result = self.run_command("infra/data", "--timeout", "5")
        self.assertEqual(0, result.returncode, result.stderr)
        applied = self.applied()
        content = applied["VolumeSnapshotContent"]["spec"]
        self.assertEqual("Retain", content["deletionPolicy"], "deleting the snapshot would delete the backup")
        self.assertEqual("bak://pvc-live/backup-new", content["source"]["snapshotHandle"])
        claim = applied["PersistentVolumeClaim"]
        self.assertEqual("data-restored-20261208t050043", claim["metadata"]["name"])
        self.assertEqual("infra", claim["metadata"]["namespace"])
        self.assertEqual({"storage": "10Gi"}, claim["spec"]["resources"]["requests"])
        self.assertEqual("longhorn", claim["spec"]["storageClassName"])
        self.assertEqual("VolumeSnapshot", claim["spec"]["dataSource"]["kind"])
        log = (self.directory / "log").read_text()
        self.assertIn("delete volumesnapshot data-restored-20261208t050043 -n infra", log)
        self.assertIn("delete volumesnapshotcontent restore-infra-data-restored-20261208t050043", log)
        self.assertNotIn("delete pvc", log)
        self.assertIn("kubectl delete pvc data-restored-20261208t050043 -n infra", result.stdout)

    def test_from_picks_an_older_backup_and_list_changes_nothing(self):
        listed = self.run_command("infra/data", "--list")
        self.assertEqual(["20261208T050043  1.00 GiB  backup-new", "20261207T050041  1.00 GiB  backup-old"],
                         listed.stdout.splitlines())
        self.assertIsNone(self.applied())
        result = self.run_command("infra/data", "--from", "20261207", "--timeout", "5")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("bak://pvc-live/backup-old", self.applied()["VolumeSnapshotContent"]["spec"]["source"]["snapshotHandle"])

    def test_refusals_apply_nothing(self):
        self.state["pvcs"]["infra/data-restored-20261208t050043"] = {"spec": {"volumeName": "x"}, "status": {"phase": "Bound"}}
        self.assertIn("already exists", self.run_command("infra/data").stderr)
        del self.state["pvcs"]["infra/data-restored-20261208t050043"]
        self.state["pvs"]["pvc-live"]["spec"]["csi"]["driver"] = "rancher.io/local-path"
        self.assertIn("not a Longhorn volume", self.run_command("infra/data").stderr)
        self.state["pvs"]["pvc-live"]["spec"]["csi"]["driver"] = "driver.longhorn.io"
        self.state["backups"] = []
        self.assertIn("no completed backup", self.run_command("infra/data").stderr)
        self.assertIn("NAMESPACE/CLAIM", self.run_command("data").stderr)
        self.assertIn("--confirm infra/data", self.run_command("infra/data", "--in-place").stderr)
        self.assertIsNone(self.applied())

    def test_in_place_swap_scales_workloads_retains_old_pv_and_rebinds_live_claim(self):
        self.state["pvcs"]["infra/data"]["metadata"] = {"labels": {"app.kubernetes.io/part-of": "demo", "swirl-cloud.io/restore": "stale"}}
        self.state["deployments"] = [{
            "metadata": {"name": "web"},
            "spec": {"replicas": 2, "template": {"spec": {"volumes": [{"name": "d", "persistentVolumeClaim": {"claimName": "data"}}]}}},
        }]
        result = self.run_command("infra/data", "--in-place", "--confirm", "infra/data", "--timeout", "5")
        self.assertEqual(0, result.returncode, result.stderr)
        log = (self.directory / "log").read_text()
        self.assertIn("scale deployments web -n infra --replicas=0", log)
        self.assertIn("get pods -n infra -o json", log)
        self.assertLess(log.index("get pods -n infra -o json"), log.index("delete pvc data -n infra"))
        self.assertIn('patch pv pvc-live --type=merge -p {"spec":{"persistentVolumeReclaimPolicy":"Retain"}}', log)
        self.assertIn('patch pv pvc-new --type=merge -p {"spec":{"claimRef":null}}', log)
        self.assertIn("scale deployments web -n infra --replicas=2", log)
        self.assertIn("previous PV pvc-live kept with reclaimPolicy=Retain", result.stdout)
        rebound = json.loads((self.directory / "applied.json").read_text())
        self.assertEqual({"app.kubernetes.io/part-of": "demo"}, rebound["metadata"].get("labels"))

    def test_in_place_statefulset_vct_matching_never_scales_sibling_statefulsets(self):
        self.state["pvcs"]["infra/data-redis-0"] = {
            "spec": {"volumeName": "pvc-live", "storageClassName": "longhorn", "accessModes": ["ReadWriteOnce"]},
            "status": {"phase": "Bound", "capacity": {"storage": "10Gi"}},
        }
        self.state["statefulsets"] = [
            {"metadata": {"name": "vault"}, "spec": {"replicas": 1, "volumeClaimTemplates": [{"metadata": {"name": "data"}}]}},
            {"metadata": {"name": "redis"}, "spec": {"replicas": 1, "volumeClaimTemplates": [{"metadata": {"name": "data"}}]}},
            {"metadata": {"name": "redis-ha"}, "spec": {"replicas": 3, "volumeClaimTemplates": [{"metadata": {"name": "data"}}]}},
        ]
        result = self.run_command("infra/data-redis-0", "--in-place", "--confirm", "infra/data-redis-0", "--timeout", "5")
        self.assertEqual(0, result.returncode, result.stderr)
        log = (self.directory / "log").read_text()
        self.assertIn("scale statefulsets redis -n infra --replicas=0", log)
        self.assertNotIn("scale statefulsets vault", log)
        self.assertNotIn("scale statefulsets redis-ha", log)

    def test_in_place_timeout_waiting_for_pods_rescales_without_deleting_pvc(self):
        self.state["deployments"] = [{
            "metadata": {"name": "web"},
            "spec": {"replicas": 2, "template": {"spec": {"volumes": [{"name": "d", "persistentVolumeClaim": {"claimName": "data"}}]}}},
        }]
        self.state["pods"] = [{
            "metadata": {"name": "web-0"},
            "spec": {"volumes": [{"name": "d", "persistentVolumeClaim": {"claimName": "data"}}]},
        }]
        result = self.run_command("infra/data", "--in-place", "--confirm", "infra/data", "--timeout", "1")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("pods releasing infra/data", result.stderr)
        log = (self.directory / "log").read_text()
        self.assertIn("scale deployments web -n infra --replicas=0", log)
        self.assertIn("scale deployments web -n infra --replicas=2", log)
        self.assertNotIn("delete pvc", log)


if __name__ == "__main__":
    unittest.main()
