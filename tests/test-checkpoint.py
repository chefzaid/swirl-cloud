#!/usr/bin/env python3
"""Guards for checkpoints, run with a fake kubectl and a fake Kubernetes API:
create snapshots every bound Longhorn claim (and only those), records the
deployed revision before any snapshot, and names snapshots within 63
characters; the expiry job deletes expired checkpoint objects only."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import importlib.util  # noqa: E402

spec = importlib.util.spec_from_file_location("checkpoint", ROOT / "scripts/checkpoint.py")
checkpoint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checkpoint)

CLAIMS = [
    {"metadata": {"namespace": "infra", "name": "postgres-v18-pvc"}, "spec": {"storageClassName": "longhorn"},
     "status": {"phase": "Bound", "capacity": {"storage": "2Gi"}}},
    {"metadata": {"namespace": "apps-indezy-prod", "name": "data"}, "spec": {"storageClassName": "longhorn-encrypted"},
     "status": {"phase": "Bound", "capacity": {"storage": "5Gi"}}},
    {"metadata": {"namespace": "infra", "name": "scratch"}, "spec": {"storageClassName": "local-path"}, "status": {"phase": "Bound"}},
    {"metadata": {"namespace": "infra", "name": "pending"}, "spec": {"storageClassName": "longhorn"}, "status": {"phase": "Pending"}},
]
FAKE_KUBECTL = textwrap.dedent("""\
    #!/usr/bin/env python3
    import json, os, sys
    args = [a for a in sys.argv[1:] if not a.startswith("--request-timeout")]
    log = os.environ["KUBECTL_LOG"]
    def say(value):
        print(json.dumps(value))
    if args[:2] == ["apply", "-f"]:
        with open(log, "a") as out:
            out.write(json.dumps({"apply": json.loads(sys.stdin.read())}) + "\\n")
    elif args[:3] == ["get", "volumesnapshotclass", "longhorn-snapshot"]:
        say({})
    elif args[:3] == ["get", "pvc", "--all-namespaces"]:
        say({"items": json.loads(os.environ["CLAIMS"])})
    elif "application" in args:
        say({"spec": {"source": {"targetRevision": "main", "repoURL": "https://gitlab.example/p.git"}},
             "status": {"sync": {"revision": "0123456789abcdef"}}})
    elif "volumesnapshot" in args and "get" in args:
        say({"status": {"readyToUse": True}})
    else:
        sys.exit("unexpected kubectl " + " ".join(args))
    """)
MOCK_API = textwrap.dedent("""\
    import { writeFileSync } from "node:fs";
    const deleted = [];
    const item = (kind, namespace, name, expires) => ({ kind, metadata: { namespace, name,
      labels: { "swirl-cloud.io/checkpoint": "cp-1" }, annotations: expires ? { "swirl-cloud.io/checkpoint-expires-at": expires } : {} } });
    globalThis.fetch = async (url, options = {}) => {
      const path = new URL(url).pathname;
      if ((options.method || "GET") === "DELETE") { deleted.push(path); return new Response(null, { status: 200 }); }
      if (path.endsWith("/volumesnapshots")) return Response.json({ items: [
        item("VolumeSnapshot", "infra", "old", "2020-01-01T00:00:00+00:00"),
        item("VolumeSnapshot", "apps", "new", "2999-01-01T00:00:00+00:00"),
        item("VolumeSnapshot", "apps", "unmarked", "")] });
      if (path.endsWith("/configmaps")) return Response.json({ items: [item("ConfigMap", "infra", "checkpoint-cp-1", "2020-01-01T00:00:00+00:00")] });
      return new Response("", { status: 404 });
    };
    process.on("exit", () => writeFileSync(process.env.RESULT, JSON.stringify(deleted)));
    """)


class Checkpoint(unittest.TestCase):
    def test_snapshot_names_fit_a_dns_label(self):
        self.assertEqual(checkpoint.snapshot_name("cp-20261115-101500", "data"), "cp-20261115-101500-data")
        long = checkpoint.snapshot_name("cp-20261115-101500", "x" * 80)
        self.assertLessEqual(len(long), 63)
        self.assertNotEqual(long, checkpoint.snapshot_name("cp-20261115-101500", "x" * 79))
        for bad_id in ("-bad", "cp-1,all=true", "cp/1", "../secret"):
            with self.assertRaises(SystemExit):
                checkpoint.validate_checkpoint_id(bad_id)

    def test_create_snapshots_bound_longhorn_claims_after_recording(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            fake = directory / "kubectl"
            fake.write_text(FAKE_KUBECTL)
            fake.chmod(0o755)
            log = directory / "log"
            env = dict(os.environ, PATH=f"{directory}:/usr/bin:/bin", KUBECTL_LOG=str(log), CLAIMS=json.dumps(CLAIMS))
            result = subprocess.run([sys.executable, str(ROOT / "scripts/checkpoint.py"), "create", "--label", "INC-1 upgrade", "--hours", "24"],
                                    env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            applied = [json.loads(line)["apply"] for line in log.read_text().splitlines()]
            self.assertEqual(applied[0]["kind"], "ConfigMap")
            data = json.loads(applied[0]["data"]["checkpoint.json"])
            self.assertEqual(data["argocd"]["revision"], "0123456789abcdef")
            self.assertEqual(data["label"], "INC-1 upgrade")
            snapshots = applied[1:]
            self.assertEqual({(s["metadata"]["namespace"], s["spec"]["source"]["persistentVolumeClaimName"]) for s in snapshots},
                             {("infra", "postgres-v18-pvc"), ("apps-indezy-prod", "data")})
            self.assertTrue(all(s["spec"]["volumeSnapshotClassName"] == "longhorn-snapshot" for s in snapshots))
            self.assertEqual({s["metadata"]["annotations"][checkpoint.EXPIRES] for s in snapshots}, {data["expires"]})
            self.assertIn("is ready", result.stdout)
            log.write_text("")
            for bad in (["--hours", "400"], ["--timeout", "0"], ["--timeout", "-5"]):
                limited = subprocess.run([sys.executable, str(ROOT / "scripts/checkpoint.py"), "create", *bad],
                                         env=env, capture_output=True, text=True, timeout=60)
                self.assertNotEqual(limited.returncode, 0, bad)
            self.assertEqual(log.read_text(), "", "a refused checkpoint recorded or snapshotted something")

    @unittest.skipUnless(shutil.which("node"), "node is required")
    def test_expiry_deletes_only_expired_checkpoint_objects(self):
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            (directory / "mock.mjs").write_text(MOCK_API)
            (directory / "token").write_text("token\n")
            env = dict(os.environ, TOKEN_FILE=str(directory / "token"), KUBERNETES_API="https://api.test", RESULT=str(directory / "result"))
            subprocess.run(["node", "--import", str(directory / "mock.mjs"), str(ROOT / "k8s/files/checkpoint-expiry.mjs")],
                           env=env, check=True, capture_output=True, text=True, timeout=60)
            self.assertEqual(sorted(json.loads((directory / "result").read_text())),
                             ["/api/v1/namespaces/infra/configmaps/checkpoint-cp-1",
                              "/apis/snapshot.storage.k8s.io/v1/namespaces/infra/volumesnapshots/old"])

    def test_database_dump_is_private_and_recorded(self):
        import gzip
        import io
        from types import SimpleNamespace
        from unittest import mock

        class FakeDump:
            payload = b"CREATE ROLE admin;\n-- PostgreSQL database cluster dump complete\n"

            def __init__(self, *args, **kwargs):
                self.stdout = io.BytesIO(self.payload)
                self.stderr = io.BytesIO(b"")

            def wait(self):
                return 0
        with tempfile.TemporaryDirectory() as name, \
                mock.patch.object(checkpoint, "run", return_value=SimpleNamespace(stdout="postgres-abc\n")), \
                mock.patch.object(checkpoint.subprocess, "Popen", FakeDump):
            dump = checkpoint.database_dump(Path(name) / "dumps", "cp-20261124-100000")
            path = Path(dump["path"])
            self.assertEqual(path.name, "cp-20261124-100000-postgresql.sql.gz")
            self.assertEqual(oct(path.stat().st_mode & 0o777), "0o600")
            self.assertEqual(gzip.decompress(path.read_bytes()), FakeDump.payload)
            self.assertEqual(len(dump["sha256"]), 64)

            # Symlinked dump directory must be refused
            sym_dir = Path(name) / "sym-dumps"
            sym_dir.symlink_to(Path(name) / "dumps")
            with self.assertRaisesRegex(SystemExit, "symlinked directory"):
                checkpoint.database_dump(sym_dir, "cp-20261124-100001")

            # Truncated pg_dumpall stream (missing completion trailer) must be discarded
            FakeDump.payload = b"CREATE ROLE admin;\n"
            with self.assertRaisesRegex(SystemExit, "did not finish"):
                checkpoint.database_dump(Path(name) / "dumps", "cp-20261124-100002")
            self.assertFalse((Path(name) / "dumps" / "cp-20261124-100002-postgresql.sql.gz").exists())

    def test_admission_policy_scopes_checkpoint_expiry_deletes_to_checkpoint_objects(self):
        import yaml
        docs = [d for d in yaml.safe_load_all((ROOT / "k8s/platform/checkpoint-expiry.yaml").read_text()) if d]
        vap = next(d for d in docs if d["kind"] == "ValidatingAdmissionPolicy")
        binding = next(d for d in docs if d["kind"] == "ValidatingAdmissionPolicyBinding")
        self.assertEqual(vap["metadata"]["name"], "swirl-cloud-checkpoint-expiry-scope")
        self.assertEqual(binding["spec"]["policyName"], vap["metadata"]["name"])
        self.assertEqual(binding["spec"]["validationActions"], ["Deny"])
        self.assertIn(
            "system:serviceaccount:infra:checkpoint-expiry",
            vap["spec"]["matchConditions"][0]["expression"],
        )
        exprs = [v["expression"] for v in vap["spec"]["validations"]]
        self.assertTrue(any("swirl-cloud.io/checkpoint" in e for e in exprs))
        self.assertTrue(any("startsWith('checkpoint-')" in e for e in exprs))

    def test_rollback_dry_run_requires_confirm_and_executes_in_safe_order(self):
        from types import SimpleNamespace
        from unittest import mock

        cp_id = "cp-20261225-070000"
        clone_name = checkpoint.rollback_clone_name(cp_id, "app-data")
        self.assertLessEqual(len(clone_name), 63)

        record_doc = {
            "id": cp_id,
            "label": "pre-upgrade",
            "argocd": {"revision": "deadbeef1234"},
            "helm": [],
            "snapshots": [{"namespace": "apps-uat", "claim": "app-data", "snapshot": f"{cp_id}-app-data"}],
        }
        calls = []

        def fake_run(*command, stdin=None, check=True):
            args = [a for a in command if not a.startswith("--request-timeout")]
            calls.append((args, stdin))
            if args == ["kubectl", "-n", "infra", "get", "configmap", f"checkpoint-{cp_id}", "-o", "json"]:
                return SimpleNamespace(returncode=0, stdout=json.dumps({"data": {"checkpoint.json": json.dumps(record_doc)}}), stderr="")
            if args == ["kubectl", "-n", "apps-uat", "get", "volumesnapshot", f"{cp_id}-app-data", "-o", "json"]:
                return SimpleNamespace(returncode=0, stdout=json.dumps({"status": {"readyToUse": True}}), stderr="")
            if args == ["kubectl", "-n", "apps-uat", "get", "pvc", "app-data", "-o", "json"]:
                return SimpleNamespace(returncode=0, stdout=json.dumps({
                    "metadata": {"name": "app-data", "namespace": "apps-uat", "labels": {"app": "demo"}},
                    "spec": {"volumeName": "pvc-old", "storageClassName": "longhorn", "accessModes": ["ReadWriteOnce"]},
                    "status": {"phase": "Bound", "capacity": {"storage": "1Gi"}},
                }), stderr="")
            if args == ["kubectl", "-n", "apps-uat", "get", "pvc", clone_name, "-o", "json"]:
                # First lookup checks clone doesn't exist; second lookup (in wait_for) sees it Bound.
                seen_apply = any(a[:3] == ["kubectl", "apply", "-f"] for a, _ in calls)
                if not seen_apply:
                    return SimpleNamespace(returncode=1, stdout="", stderr="NotFound")
                return SimpleNamespace(returncode=0, stdout=json.dumps({
                    "spec": {"volumeName": "pvc-new"}, "status": {"phase": "Bound"},
                }), stderr="")
            if args == ["kubectl", "-n", "apps-uat", "get", "deployments", "-o", "json"]:
                return SimpleNamespace(returncode=0, stdout=json.dumps({"items": [{
                    "metadata": {"name": "demo-app"},
                    "spec": {"replicas": 2, "template": {"spec": {"volumes": [{"persistentVolumeClaim": {"claimName": "app-data"}}]}}},
                }]}), stderr="")
            if args == ["kubectl", "-n", "apps-uat", "get", "statefulsets", "-o", "json"]:
                return SimpleNamespace(returncode=0, stdout=json.dumps({"items": []}), stderr="")
            if args == ["kubectl", "-n", "infra", "get", "applications.argoproj.io", "-o", "json"]:
                return SimpleNamespace(returncode=0, stdout=json.dumps({"items": [{
                    "metadata": {"name": "demo-uat"},
                    "spec": {"destination": {"namespace": "apps-uat"}, "syncPolicy": {"automated": {"prune": True, "selfHeal": True}}},
                }]}), stderr="")
            if args == ["kubectl", "-n", "apps-uat", "get", "pods", "-o", "json"]:
                return SimpleNamespace(returncode=0, stdout=json.dumps({"items": []}), stderr="")
            return SimpleNamespace(returncode=0, stdout="{}", stderr="")

        with mock.patch.object(checkpoint, "run", side_effect=fake_run):
            # Missing --confirm must refuse before calling kubectl.
            bad_args = SimpleNamespace(id=cp_id, namespace=None, apply=True, confirm="wrong", resume_argocd=False, timeout=60, format="json")
            with self.assertRaises(SystemExit):
                checkpoint.rollback(bad_args)
            self.assertEqual([], calls)

            # Dry-run plan mutates nothing.
            plan = checkpoint.plan_rollback(cp_id)
            self.assertEqual(plan["volumes"][0]["oldVolume"], "pvc-old")
            self.assertEqual(plan["workloads"], [{"namespace": "apps-uat", "kind": "deployments", "name": "demo-app", "replicas": 2}])
            self.assertEqual(plan["argocdApps"][0]["name"], "demo-uat")
            self.assertFalse(any(a[1] in ("apply", "patch", "scale", "delete") for a, _ in calls))

            # Execute rollback verifies safe ordering: clone -> pause Argo CD -> scale 0 -> Retain -> rebind -> scale 2.
            calls.clear()
            done = checkpoint.execute_rollback(plan, timeout=60, resume_argocd=False)
            self.assertTrue(done["applied"])
            self.assertEqual(done["pausedArgocdApps"], ["demo-uat"])
            self.assertFalse(done["resumedArgocd"])
            verbs = [a[1] if a[1] != "-n" else a[3] for a, _ in calls if (a[1] if a[1] != "-n" else a[3]) in ("apply", "patch", "scale", "delete")]
            clone_idx = next(i for i, (a, s) in enumerate(calls) if a[:2] == ["kubectl", "apply"] and clone_name in (s or ""))
            pause_idx = next(i for i, (a, _) in enumerate(calls) if "application" in a and "patch" in a)
            scale0_idx = next(i for i, (a, _) in enumerate(calls) if "scale" in a and "--replicas=0" in a)
            retain_idx = next(i for i, (a, _) in enumerate(calls) if "patch" in a and "pv" in a and "pvc-old" in a)
            scale2_idx = next(i for i, (a, _) in enumerate(calls) if "scale" in a and "--replicas=2" in a)
            self.assertLess(clone_idx, pause_idx)
            self.assertLess(pause_idx, scale0_idx)
            self.assertLess(scale0_idx, retain_idx)
            self.assertLess(retain_idx, scale2_idx)
            self.assertIn("delete", verbs)


if __name__ == "__main__":
    unittest.main()
