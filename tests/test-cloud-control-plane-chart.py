#!/usr/bin/env python3
"""Tests for the opt-in hardened cloud-control-plane Helm template and stdlib-only runtime."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
BASE_VALUES = {
    "publicDomain": "example.com",
    "internalDnsZone": "internal.example.com",
    "gitopsRepositoryURL": "https://example.com/swirl-cloud.git",
    "cloudflareAccessTeamName": "team",
    "organizationName": "Example",
    "organizationSlug": "example",
}


class CloudControlPlaneChartTests(unittest.TestCase):
    def render(self, overrides):
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump({**BASE_VALUES, **overrides}, f)
            f.flush()
            result = subprocess.run(
                ["helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--namespace", "infra",
                 "--values", f.name, "--show-only", "templates/cloud-control-plane.yaml"],
                capture_output=True, text=True, check=False,
            )
        return result

    def test_disabled_by_default_renders_no_objects(self):
        res = self.render({})
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("could not find template", res.stderr)

    def test_enabled_renders_restricted_hardened_workload_and_network_policies(self):
        res = self.render({"cloudControlPlane": {"enabled": True, "storageSize": "10Gi", "rateLimit": 60}})
        self.assertEqual(res.returncode, 0, res.stderr)
        docs = [d for d in yaml.safe_load_all(res.stdout) if d]
        kinds = {d["kind"] for d in docs}
        self.assertEqual(
            kinds,
            {
                "ServiceAccount", "ExternalSecret", "ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding",
                "PersistentVolumeClaim", "Deployment", "Service", "Middleware", "Ingress", "NetworkPolicy",
            },
        )
        # Strict least-privilege invariant: cloud-control-plane RBAC NEVER accesses Kubernetes Secret objects
        for rbac_doc in (d for d in docs if d["kind"] in ("ClusterRole", "Role")):
            for rule in rbac_doc.get("rules") or []:
                self.assertNotIn("secrets", rule.get("resources") or [])

        # Office-hours scaler SA/Role/RoleBinding strictly scoped to non-prod namespaces only
        oh_sa_ns = {d["metadata"]["namespace"] for d in docs if d["kind"] == "ServiceAccount" and d["metadata"]["name"] == "swirl-office-hours-scaler"}
        self.assertEqual(oh_sa_ns, {"apps-int", "apps-uat"})
        oh_role_ns = {d["metadata"]["namespace"] for d in docs if d["kind"] == "Role" and d["metadata"]["name"] == "swirl-office-hours-scaler"}
        self.assertEqual(oh_role_ns, {"apps-int", "apps-uat"})

        dep = next(d for d in docs if d["kind"] == "Deployment")
        pod_spec = dep["spec"]["template"]["spec"]
        self.assertTrue(pod_spec["automountServiceAccountToken"])
        self.assertTrue(
            any(
                v.get("name") == "vault-token"
                and v.get("projected", {}).get("sources", [{}])[0].get("serviceAccountToken", {}).get("audience") == "vault"
                for v in pod_spec.get("volumes") or []
            )
        )
        self.assertEqual(pod_spec["securityContext"]["runAsNonRoot"], True)
        self.assertEqual(pod_spec["securityContext"]["seccompProfile"]["type"], "RuntimeDefault")
        init_c = pod_spec["initContainers"][0]
        self.assertEqual(init_c["name"], "render-console")
        self.assertIn("@sha256:", init_c["image"])
        self.assertTrue(init_c["securityContext"]["readOnlyRootFilesystem"])
        self.assertIn("/app/render-cloud-console.py", init_c["command"])
        brand_idx = init_c["command"].index("--brand-name")
        self.assertEqual(init_c["command"][brand_idx + 1], "Example Cloud")
        container = pod_spec["containers"][0]
        self.assertIn("@sha256:", container["image"])
        self.assertIn("--console-dir", container["command"])
        self.assertIn("--trust-forward-auth", container["command"])
        self.assertTrue(container["securityContext"]["readOnlyRootFilesystem"])
        self.assertFalse(container["securityContext"]["allowPrivilegeEscalation"])
        self.assertEqual(container["securityContext"]["capabilities"]["drop"], ["ALL"])
        self.assertEqual(dep["spec"]["template"]["metadata"]["annotations"]["prometheus.io/path"], "/v1/metrics")
        self.assertEqual(
            dep["metadata"]["annotations"].get("swirl-cloud.io/backup-sqlite"),
            "/var/lib/swirl-cloud-cp/cloud.db",
        )

        mw = next(d for d in docs if d["kind"] == "Middleware")
        self.assertEqual(mw["metadata"]["name"], "platform-access-cloud-console")
        self.assertIn("access-cloud-console,platform-admins", mw["spec"]["forwardAuth"]["address"])

        ing = next(d for d in docs if d["kind"] == "Ingress")
        ann = ing["metadata"]["annotations"]
        self.assertEqual(ann["swirl-cloud.io/page-probe-backend"], "cloud-control-plane:8090")
        self.assertIn("infra-platform-access-cloud-console@kubernetescrd", ann["traefik.ingress.kubernetes.io/router.middlewares"])
        self.assertNotIn("gethomepage.dev/enabled", ann)
        paths = [p["path"] for p in ing["spec"]["rules"][0]["http"]["paths"]]
        self.assertEqual(paths, ["/console", "/v1"])

        # Homepage static tile, French translation, and portal-gate access group stay in lockstep
        homepage_yaml = (ROOT / "k8s/platform/homepage.yaml").read_text()
        self.assertIn("Cloud Console:", homepage_yaml)
        self.assertIn("https://cloud.__PUBLIC_DOMAIN__/console/", homepage_yaml)
        homepage_fr = yaml.safe_load((ROOT / "k8s/files/homepage-fr.yaml").read_text())
        self.assertIn("Spawn VMs, VPCs, volumes, PostgreSQL, Kubernetes, and S3 buckets", homepage_fr)
        portal_access = json.loads((ROOT / "k8s/files/portal-access.json").read_text())
        self.assertEqual(portal_access["groups"]["Cloud Console"], "access-cloud-console")

        pvc = next(d for d in docs if d["kind"] == "PersistentVolumeClaim")
        self.assertEqual(pvc["spec"]["resources"]["requests"]["storage"], "10Gi")

        nps = {d["metadata"]["name"]: d for d in docs if d["kind"] == "NetworkPolicy"}
        self.assertIn("cloud-control-plane-ingress", nps)
        self.assertIn("cloud-control-plane-egress", nps)

        # French and German portalLanguage localize the rendered console initContainer
        for lang in ("fr", "de"):
            loc_res = self.render({"cloudControlPlane": {"enabled": True, "driver": "kubectl"}, "portalLanguage": lang})
            self.assertEqual(loc_res.returncode, 0, loc_res.stderr)
            loc_docs = [d for d in yaml.safe_load_all(loc_res.stdout) if d]
            loc_dep = next(d for d in loc_docs if d["kind"] == "Deployment")
            self.assertTrue(loc_dep["spec"]["template"]["spec"]["automountServiceAccountToken"])
            self.assertIn(lang, loc_dep["spec"]["template"]["spec"]["initContainers"][0]["command"])

    def test_kubectl_driver_adds_tenant_provisioner_scoped_by_admission(self):
        memory_docs = [d for d in yaml.safe_load_all(self.render({"cloudControlPlane": {"enabled": True}}).stdout) if d]
        self.assertFalse([d for d in memory_docs if d["metadata"]["name"].startswith("cloud-control-plane-tenant-provisioner")])
        self.assertFalse([d for d in memory_docs if d["kind"].startswith("ValidatingAdmissionPolicy")])

        res = self.render({"cloudControlPlane": {"enabled": True, "driver": "kubectl"}})
        self.assertEqual(res.returncode, 0, res.stderr)
        docs = [d for d in yaml.safe_load_all(res.stdout) if d]
        role = next(d for d in docs if d["kind"] == "ClusterRole" and d["metadata"]["name"] == "cloud-control-plane-tenant-provisioner")
        resources = {r for rule in role["rules"] for r in rule["resources"]}
        self.assertNotIn("secrets", resources)
        self.assertTrue({"virtualmachines", "virtualmachineinstancemigrations", "virtualmachineinstances/console", "virtualmachineinstances/vnc", "virtualmachinesnapshots", "volumesnapshots", "subnets", "clusters", "bucketclaims", "persistentvolumeclaims", "resourcequotas", "jobs", "localqueues"} <= resources)
        for rule in role["rules"]:
            self.assertNotIn("*", rule["verbs"])
            self.assertNotIn("*", rule["resources"])
        binding = next(d for d in docs if d["kind"] == "ClusterRoleBinding" and d["metadata"]["name"] == "cloud-control-plane-tenant-provisioner")
        self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "name": "cloud-control-plane", "namespace": "infra"}])

        vap = next(d for d in docs if d["kind"] == "ValidatingAdmissionPolicy")
        self.assertEqual(vap["spec"]["failurePolicy"], "Fail")
        self.assertIn("system:serviceaccount:infra:cloud-control-plane", vap["spec"]["matchConditions"][0]["expression"])
        rules = " ".join(v["expression"] for v in vap["spec"]["validations"])
        self.assertIn("startsWith('tenant-')", rules)
        self.assertIn("variables.managed", rules)
        vapb = next(d for d in docs if d["kind"] == "ValidatingAdmissionPolicyBinding")
        self.assertEqual(vapb["spec"]["policyName"], vap["metadata"]["name"])
        self.assertEqual(vapb["spec"]["validationActions"], ["Deny"])

    def test_postgres_ha_multi_replica_and_sqlite_rwo_guard(self):
        # Refuses replicas > 1 without PostgreSQL databaseUrlSecret (RWO SQLite safety)
        bad = self.render({"cloudControlPlane": {"enabled": True, "replicas": 2}})
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("databaseUrlSecret", bad.stderr)

        # With PostgreSQL secret + replicas=2: RollingUpdate, PDB, spread, 5432 egress, no RWO PVC
        res = self.render({
            "cloudControlPlane": {
                "enabled": True,
                "replicas": 2,
                "databaseUrlSecret": "cloud-control-plane-pg-dsn",
            }
        })
        self.assertEqual(res.returncode, 0, res.stderr)
        docs = [d for d in yaml.safe_load_all(res.stdout) if d]
        self.assertFalse([d for d in docs if d["kind"] == "PersistentVolumeClaim"])
        pdb = next(d for d in docs if d["kind"] == "PodDisruptionBudget")
        self.assertEqual(pdb["spec"]["minAvailable"], 1)
        dep = next(d for d in docs if d["kind"] == "Deployment")
        self.assertNotIn("swirl-cloud.io/backup-sqlite", dep["metadata"].get("annotations") or {})
        self.assertEqual(dep["spec"]["replicas"], 2)
        self.assertEqual(dep["spec"]["strategy"]["type"], "RollingUpdate")
        self.assertEqual(dep["spec"]["strategy"]["rollingUpdate"]["maxUnavailable"], 0)
        self.assertTrue(dep["spec"]["template"]["spec"].get("topologySpreadConstraints"))
        envs = {e["name"]: e for e in dep["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual(envs["CLOUD_CONTROL_PLANE_DB_URL"]["valueFrom"]["secretKeyRef"]["name"], "cloud-control-plane-pg-dsn")
        egress = next(d for d in docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "cloud-control-plane-egress")
        ports = {p["port"] for rule in egress["spec"]["egress"] for p in rule.get("ports") or []}
        self.assertIn(5432, ports)

    def test_json_catalogue_loads_without_pyyaml(self):
        with tempfile.TemporaryDirectory() as tmp:
            cat_json = Path(tmp) / "cloud-sizes.json"
            cat_json.write_text(json.dumps(yaml.safe_load((ROOT / "config/cloud-sizes.yaml").read_text())))
            code = f"""
import sys
sys.modules['yaml'] = None
sys.path.insert(0, {str(ROOT / 'scripts/lib')!r})
import cloud_sizes, cloud_control_plane as cp
plane = cp.CloudControlPlane({str(Path(tmp) / 'c.db')!r}, catalog_path={str(cat_json)!r})
vm, _ = plane.create_resource(org_id='o', project_id='p', kind='vm', name='v1', size='vm-burstable-1')
plane.reconcile_all()
assert plane.get_resource(vm['id'])['actual_state'] == 'running'
assert 'swirl_cloud_cp_resources' in plane.prometheus_metrics()
plane.close()
"""
            proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_verify_platform_checks_cloud_control_plane_when_deployed(self):
        import importlib.util
        from unittest import mock

        spec = importlib.util.spec_from_file_location("verify_platform_cp", ROOT / "scripts/verify-platform.py")
        vp = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vp)

        # Absent -> silently skipped (no WARN/FAIL)
        r_absent = vp.Report()
        with mock.patch.object(vp, "items", return_value=[]):
            vp.check_cloud_control_plane(r_absent)
        self.assertEqual(r_absent.results, [])

        dep_ok = [{"metadata": {"name": "cloud-control-plane"}, "spec": {"replicas": 1}, "status": {"readyReplicas": 1}}]
        # Healthy & in sync -> PASS
        r_ok = vp.Report()
        with mock.patch.object(vp, "items", return_value=dep_ok), \
                mock.patch.object(vp.subprocess, "run", return_value=mock.Mock(returncode=0, stdout='{"ok": true, "in_sync": true}\n')):
            vp.check_cloud_control_plane(r_ok)
        self.assertEqual(r_ok.results[0]["status"], vp.PASS)

        # Drift detected -> WARN
        r_drift = vp.Report()
        with mock.patch.object(vp, "items", return_value=dep_ok), \
                mock.patch.object(vp.subprocess, "run", return_value=mock.Mock(returncode=0, stdout='{"ok": true, "in_sync": false}\n')):
            vp.check_cloud_control_plane(r_drift)
        self.assertEqual(r_drift.results[0]["status"], vp.WARN)
        self.assertIn("drift detected", r_drift.results[0]["summary"])

        # 0 Ready -> FAIL
        r_fail = vp.Report()
        dep_down = [{"metadata": {"name": "cloud-control-plane"}, "spec": {"replicas": 1}, "status": {"readyReplicas": 0}}]
        with mock.patch.object(vp, "items", return_value=dep_down):
            vp.check_cloud_control_plane(r_fail)
        self.assertEqual(r_fail.results[0]["status"], vp.FAIL)


if __name__ == "__main__":
    unittest.main()
