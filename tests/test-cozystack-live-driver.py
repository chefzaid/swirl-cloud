#!/usr/bin/env python3
"""Tests for the live Kubernetes-API driver (TODO §67 C): server-side apply,
tenant namespace bootstrap, operator-API gating, verify/delete/drift across CRDs,
and the /v1/driver/capabilities endpoint. Uses a recording fake API client, so
nothing touches a real cluster."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
import tempfile
import threading
import unittest
from urllib.parse import unquote
from urllib.request import Request, urlopen

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import cloud_control_plane as cp  # noqa: E402
import cloud_sizes  # noqa: E402
import cozystack_driver as cd  # noqa: E402


class ApiError(RuntimeError):
    def __init__(self, status):
        super().__init__(f"HTTP {status}")
        self.status_code = status


class FakeKubeApi:
    """Minimal in-memory Kubernetes API: discovery, server-side apply, GET, list by label, DELETE."""

    def __init__(self, served_groups):
        self.served = set(served_groups) | {"v1", "apps/v1", "networking.k8s.io/v1"}
        self.objects = {}  # path -> manifest
        self.calls = []

    def _request(self, method, path, body=None, *, content_type="application/json", expect_json=True):
        self.calls.append((method, path.split("?")[0], content_type))
        base, _, query = path.partition("?")
        if method == "GET" and base.startswith("/apis/") and base.count("/") == 3:
            if base[len("/apis/"):] in self.served:
                return {"kind": "APIResourceList"}
            raise ApiError(404)
        if method == "PATCH":
            assert content_type == "application/apply-patch+yaml"
            assert "fieldManager=swirl-cloud-control-plane" in query and "force=true" in query
            self.objects[base] = json.loads(json.dumps(body))
            return body
        if method == "GET" and "labelSelector=" in query:
            key, _, value = unquote(query.split("labelSelector=", 1)[1]).partition("=")
            root, _, plural = base.rpartition("/")
            items = [obj for p, obj in self.objects.items()
                     if p.startswith(root + "/") and p.split("/")[-2] == plural
                     and obj["metadata"].get("labels", {}).get(key) == value]
            return {"items": items}
        if method == "GET":
            if base in self.objects:
                return self.objects[base]
            raise ApiError(404)
        if method == "DELETE":
            if self.objects.pop(base, None) is None:
                raise ApiError(404)
            return {}
        raise AssertionError(f"unexpected {method} {path}")


def _resource(kind, rid, size):
    return {"id": rid, "kind": kind, "name": rid, "org_id": "acme", "project_id": "web",
            "desired_state": "running", "spec": {}, "size": size}


class LiveDriverTests(unittest.TestCase):
    def test_volume_applies_namespace_isolation_and_claim_with_server_side_apply(self):
        api = FakeKubeApi(served_groups=[])
        drv = cd.KubectlCozystackDriver(client=api)
        res = _resource("volume", "vol_abc123", "vol-replicated-20")
        drv.apply(res, cloud_sizes.get_size("volume", "vol-replicated-20"))
        ns = cd.tenant_namespace("acme", "web")
        paths = list(api.objects)
        self.assertEqual(paths[0], f"/api/v1/namespaces/{ns}")
        self.assertIn(f"/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/tenant-default-deny", paths)
        self.assertIn(f"/api/v1/namespaces/{ns}/persistentvolumeclaims/vol-abc123", paths)
        ns_labels = api.objects[paths[0]]["metadata"]["labels"]
        self.assertEqual(ns_labels["pod-security.kubernetes.io/enforce"], "baseline")
        self.assertEqual(ns_labels["app.kubernetes.io/managed-by"], "swirl-cloud-control-plane")
        self.assertTrue(drv.verify(res))
        self.assertEqual(drv.live_resource_ids(), {"vol_abc123"})
        drv.delete("vol_abc123")
        self.assertFalse(drv.verify(res))
        self.assertEqual(drv.live_resource_ids(), set())
        # The tenant namespace and its isolation policy stay for the project's next resource.
        self.assertIn(f"/api/v1/namespaces/{ns}", api.objects)

    def test_kind_without_operator_api_is_refused_before_any_write(self):
        api = FakeKubeApi(served_groups=[])
        drv = cd.KubectlCozystackDriver(client=api)
        with self.assertRaisesRegex(cd.DriverCapabilityError, "kubevirt.io/v1"):
            drv.apply(_resource("vm", "vm_x1", "vm-burstable-1"), cloud_sizes.get_size("vm", "vm-burstable-1"))
        self.assertEqual(api.objects, {})
        self.assertFalse([c for c in api.calls if c[0] in ("PATCH", "DELETE")])

    def test_capabilities_reflect_served_operator_apis(self):
        drv = cd.KubectlCozystackDriver(client=FakeKubeApi(served_groups=["postgresql.cnpg.io/v1"]))
        caps = drv.capabilities()
        self.assertEqual(set(caps), set(cd.PRIMARY_OBJECT))
        self.assertTrue(caps["postgres"]["available"])
        self.assertTrue(caps["volume"]["available"])
        self.assertFalse(caps["vm"]["available"])
        self.assertEqual(caps["vm"]["missing"], ["cdi.kubevirt.io/v1beta1", "kubevirt.io/v1"])
        self.assertEqual(caps["kubernetes"]["missing"], ["cluster.x-k8s.io/v1beta1", "kamaji.clastix.io/v1alpha1"])
        self.assertTrue(all(v["available"] for v in cd.InMemoryCozystackDriver().capabilities().values()))

    def test_vm_uses_cdi_datavolume_template_from_golden_datasource(self):
        docs = cd.render_manifests(
            _resource("vm", "vm_boot1", "vm-burstable-1"),
            cloud_sizes.get_size("vm", "vm-burstable-1"),
        )
        self.assertEqual(len(docs), 1)
        vm = docs[0]
        self.assertEqual(vm["kind"], "VirtualMachine")
        dvt = vm["spec"]["dataVolumeTemplates"][0]
        self.assertEqual(dvt["metadata"]["name"], "vm-boot1-root")
        self.assertEqual(dvt["spec"]["sourceRef"], {
            "kind": "DataSource",
            "name": "ubuntu-24-04-lts",
            "namespace": cd.GOLDEN_IMAGE_NAMESPACE,
        })
        vols = vm["spec"]["template"]["spec"]["volumes"]
        self.assertIn({"name": "rootdisk", "dataVolume": {"name": "vm-boot1-root"}}, vols)

    def test_vm_renders_gpu_passthrough_mig_and_amd_sev_snp_confidential_spec(self):
        res = _resource("vm", "vm_gpu1", "vm-standard-2")
        res["spec"] = {"gpus": 2, "gpuDeviceName": "nvidia.com/mig-1g.10gb", "confidential": True}
        vm = cd.render_manifests(res, cloud_sizes.get_size("vm", "vm-standard-2"))[0]
        tpl_spec = vm["spec"]["template"]["spec"]
        domain = tpl_spec["domain"]
        self.assertEqual(domain["devices"]["gpus"], [
            {"name": "gpu-0", "deviceName": "nvidia.com/mig-1g.10gb"},
            {"name": "gpu-1", "deviceName": "nvidia.com/mig-1g.10gb"},
        ])
        self.assertTrue(domain["cpu"]["dedicatedCpuPlacement"])
        self.assertFalse(domain["devices"]["autoattachMemBalloon"])
        self.assertEqual(domain["launchSecurity"]["sev"]["policy"], {"encryptedState": True, "noDebug": True})
        self.assertEqual(tpl_spec["nodeSelector"], {"swirl-cloud.io/gpu": "true", "swirl-cloud.io/amd-sev-snp": "true"})

        # Reject invalid GPU device name
        bad = _resource("vm", "vm_gpu2", "vm-standard-2")
        bad["spec"] = {"gpus": 1, "gpuDeviceName": "bad device name!"}
        with self.assertRaises(ValueError):
            cd.render_manifests(bad, cloud_sizes.get_size("vm", "vm-standard-2"))

        # Reject cross-tenant / platform imageNamespace override and multiline/private SSH keys
        for bad_spec in (
            {"imageNamespace": "infra"},
            {"imageNamespace": "tenant-other-proj"},
            {"sshPublicKey": "ssh-ed25519 AAAA\nssh-ed25519 BBBB"},
            {"sshPublicKey": "-----BEGIN " + "OPENSSH PRIVATE KEY-----"},
        ):
            bad_vm = _resource("vm", "vm_iso1", "vm-standard-2")
            bad_vm["spec"] = bad_spec
            with self.assertRaises(ValueError, msg=f"Should reject VM spec {bad_spec}"):
                cd.render_manifests(bad_vm, cloud_sizes.get_size("vm", "vm-standard-2"))

        # Tenant's own namespace is still allowed for project-local cloned DataSources
        local_vm = _resource("vm", "vm_iso2", "vm-standard-2")
        local_vm["spec"] = {"imageNamespace": "tenant-acme-web"}
        docs_local = cd.render_manifests(local_vm, cloud_sizes.get_size("vm", "vm-standard-2"))
        self.assertEqual(docs_local[0]["spec"]["dataVolumeTemplates"][0]["spec"]["sourceRef"]["namespace"], "tenant-acme-web")

        # KubeVirt console subresource paths match tenant namespace + VMI name
        import cloud_console_session as ccs
        self.assertEqual(
            ccs.kubevirt_subresource_path("acme", "web", "vm_gpu1", "serial"),
            "/apis/subresources.kubevirt.io/v1/namespaces/tenant-acme-web/virtualmachineinstances/vm-gpu1/console",
        )
        self.assertEqual(
            ccs.kubevirt_subresource_path("acme", "web", "vm_gpu1", "vnc"),
            "/apis/subresources.kubevirt.io/v1/namespaces/tenant-acme-web/virtualmachineinstances/vm-gpu1/vnc",
        )

    def test_every_rendered_manifest_type_is_registered(self):
        for kind in cd.PRIMARY_OBJECT:
            with self.subTest(kind=kind):
                if kind in ("network", "firewall"):
                    size = {"name": "standard", "monthlyEur": 0.0}
                else:
                    size = cloud_sizes.list_sizes(kind)[0]
                for doc in cd.render_manifests(_resource(kind, f"{kind}_1", size["name"]), size):
                    self.assertIn((doc["apiVersion"], doc["kind"]), cd.RESOURCE_TYPES)
                    self.assertEqual(doc["metadata"]["labels"]["app.kubernetes.io/managed-by"], "swirl-cloud-control-plane")

    def test_control_plane_provisions_volume_and_drift_is_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeKubeApi(served_groups=[])
            plane = cp.CloudControlPlane(str(pathlib.Path(tmp) / "d.db"),
                                         driver=cd.KubectlCozystackDriver(client=api))
            vol, _ = plane.create_resource(org_id="acme", project_id="web", kind="volume", name="data",
                                           size="vol-replicated-20", actor="alice", role="developer")
            plane.reconcile_all()
            state = plane.conn.execute("SELECT actual_state FROM resources WHERE id=?", (vol["id"],)).fetchone()[0]
            self.assertEqual(state, "running")
            ns = cd.tenant_namespace("acme", "web")
            rq_path = f"/api/v1/namespaces/{ns}/resourcequotas/tenant-quota"
            self.assertIn(rq_path, api.objects)
            hard = api.objects[rq_path]["spec"]["hard"]
            self.assertEqual(hard["requests.cpu"], str(cp.DEFAULT_QUOTA["vcpu"]))
            self.assertEqual(hard["requests.memory"], f"{cp.DEFAULT_QUOTA['memory_mib']}Mi")
            self.assertEqual(hard["requests.storage"], f"{cp.DEFAULT_QUOTA['volume_gib']}Gi")
            self.assertEqual(plane.reconcile_drift(actor="root", role="owner")["in_sync"], True)
            with self.assertRaisesRegex(cp.ControlPlaneError, "cannot provision 'vm' yet"):
                plane.create_resource(org_id="acme", project_id="web", kind="vm", name="web-1",
                                      size="vm-burstable-1", actor="alice", role="developer")
            self.assertEqual(plane.conn.execute("SELECT COUNT(*) FROM resources WHERE kind='vm'").fetchone()[0], 0)
            plane.close()

    def test_snapshot_peering_and_live_migration_reconcile_via_live_driver(self):
        api = FakeKubeApi(served_groups=[
            "kubevirt.io/v1",
            "cdi.kubevirt.io/v1beta1",
            "kubeovn.io/v1",
            "snapshot.kubevirt.io/v1beta1",
            "snapshot.storage.k8s.io/v1",
        ])
        drv = cd.KubectlCozystackDriver(client=api)
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(str(pathlib.Path(tmp) / "life.db"), driver=drv)
            try:
                h1 = plane.enroll_host(name="hv-1", region="eu-west-1", zone="a", arch="x86_64",
                                       total_vcpu=32, total_memory_mib=65536, total_disk_gib=1000,
                                       actor="root", role="owner")
                plane.enroll_host(name="hv-2", region="eu-west-1", zone="b", arch="x86_64",
                                  total_vcpu=32, total_memory_mib=65536, total_disk_gib=1000,
                                  actor="root", role="owner")
                n1, _ = plane.create_resource(org_id="acme", project_id="app", kind="network", name="app-net",
                                              spec={"cidr": "10.240.1.0/24"}, actor="alice", role="developer")
                n2, _ = plane.create_resource(org_id="acme", project_id="db", kind="network", name="db-net",
                                              spec={"cidr": "10.240.2.0/24"}, actor="alice", role="developer")
                vm, _ = plane.create_resource(org_id="acme", project_id="app", kind="vm", name="web-1",
                                              size="vm-burstable-1", actor="alice", role="developer")
                plane.reconcile_all()

                # Snapshot applies VirtualMachineSnapshot into tenant-acme-app
                snap_res = plane.create_snapshot(vm["id"], name="pre-upgrade", actor="alice", role="developer")
                snap_name = cd._k8s_name(snap_res["snapshot"]["id"])
                snap_path = f"/apis/snapshot.kubevirt.io/v1beta1/namespaces/tenant-acme-app/virtualmachinesnapshots/{snap_name}"
                self.assertIn(snap_path, api.objects)

                # Approved peering applies cross-namespace NetworkPolicy into tenant-acme-db
                peer = plane.request_peering(n1["id"], n2["id"], actor="alice", role="developer")
                plane.approve_peering(peer["id"], actor="bob", role="owner")
                peer_path = f"/apis/networking.k8s.io/v1/namespaces/tenant-acme-db/networkpolicies/{cd._k8s_name(peer['id'])}"
                self.assertIn(peer_path, api.objects)

                # Host drain triggers KubeVirt VirtualMachineInstanceMigration on reconcile
                vm_host = plane.conn.execute("SELECT host_id FROM resources WHERE id=?", (vm["id"],)).fetchone()[0]
                drain = plane.drain_host(vm_host or h1["id"], actor="root", role="admin")
                self.assertEqual(len(drain["migrations"]), 1)
                plane.reconcile_all()
                mig_job = drain["migrations"][0]["job_id"]
                mig_path = f"/apis/kubevirt.io/v1/namespaces/tenant-acme-app/virtualmachineinstancemigrations/{cd._k8s_name(mig_job)}"
                self.assertIn(mig_path, api.objects)
                # Drift sweep ignores snapshots/migrations and stays in sync
                self.assertTrue(plane.reconcile_drift(actor="root", role="owner")["in_sync"])
            finally:
                plane.close()

    def test_valkey_rwx_volume_and_firewall_egress_manifests(self):
        # 1. Valkey emits headless Service + StatefulSet with digest-pinned image, /data mount & optional secret auth
        valkey_docs = cd.render_manifests(
            {"id": "res_vk_1", "org_id": "acme", "project_id": "app", "kind": "valkey",
             "name": "cache", "desired_state": "running", "spec": {"passwordSecret": "vk-auth"}},
            {"instances": 1, "vcpu": 1, "memoryMiB": 512, "storageGiB": 5},
        )
        self.assertEqual([d["kind"] for d in valkey_docs], ["StatefulSet", "Service"])
        self.assertEqual(valkey_docs[1]["spec"]["clusterIP"], "None")
        self.assertIs(valkey_docs[0]["spec"]["template"]["spec"]["hostUsers"], False)
        ctr = valkey_docs[0]["spec"]["template"]["spec"]["containers"][0]
        self.assertIn("@sha256:", ctr["image"])
        self.assertEqual(ctr["ports"][0]["containerPort"], 6379)
        self.assertEqual(ctr["volumeMounts"][0]["mountPath"], "/data")
        self.assertEqual(ctr["envFrom"][0]["secretRef"]["name"], "vk-auth")

        # Valkey rejects unpinned images and invalid secret names
        with self.assertRaises(ValueError):
            cd.render_manifests(
                {"id": "res_vk_bad1", "org_id": "acme", "project_id": "app", "kind": "valkey",
                 "name": "cache", "desired_state": "running", "spec": {"image": "valkey:latest"}},
                {"instances": 1, "vcpu": 1, "memoryMiB": 512, "storageGiB": 5},
            )
        with self.assertRaises(ValueError):
            cd.render_manifests(
                {"id": "res_vk_bad2", "org_id": "acme", "project_id": "app", "kind": "valkey",
                 "name": "cache", "desired_state": "running", "spec": {"passwordSecret": "../bad"}},
                {"instances": 1, "vcpu": 1, "memoryMiB": 512, "storageGiB": 5},
            )
        # Network rejects loopback/wildcard CIDRs; loadbalancer rejects bad protocol/bool ports; delete rejects bad ID
        for bad_cidr in ("127.0.0.0/8", "0.0.0.0/0", "not-a-cidr"):
            with self.assertRaises(ValueError):
                cd.render_manifests(
                    {"id": "res_net_bad", "org_id": "acme", "project_id": "app", "kind": "network",
                     "name": "badnet", "desired_state": "running", "spec": {"cidr": bad_cidr}},
                    {},
                )
        with self.assertRaises(ValueError):
            cd.render_manifests(
                {"id": "res_lb_bad", "org_id": "acme", "project_id": "app", "kind": "loadbalancer",
                 "name": "badlb", "desired_state": "running", "spec": {"ports": [{"protocol": "TCP", "port": True}]}},
                {},
            )
        with self.assertRaises(ValueError):
            cd.KubectlCozystackDriver(client=FakeKubeApi(served_groups=[])).delete("vm_1,evil!=1")

        # 2. Volume supports ReadWriteMany and refuses invalid accessMode
        rwx = cd.render_manifests(
            {"id": "res_vol_rwx", "org_id": "acme", "project_id": "app", "kind": "volume",
             "name": "shared", "desired_state": "running", "spec": {"accessMode": "ReadWriteMany"}},
            {"storageClass": "longhorn", "sizeGiB": 20},
        )
        self.assertEqual(rwx[0]["spec"]["accessModes"], ["ReadWriteMany"])
        with self.assertRaises(ValueError):
            cd.render_manifests(
                {"id": "res_vol_bad", "org_id": "acme", "project_id": "app", "kind": "volume",
                 "name": "bad", "desired_state": "running", "spec": {"accessMode": "InvalidMode"}},
                {"storageClass": "longhorn", "sizeGiB": 20},
            )

        # 3. Firewall supports ingress + egress + endPort + except CIDRs and validates invalid ports
        fw = cd.render_manifests(
            {"id": "res_fw_1", "org_id": "acme", "project_id": "app", "kind": "firewall",
             "name": "edge-fw", "desired_state": "running", "spec": {
                 "ingress": [{"protocol": "TCP", "port": 8000, "endPort": 8080, "cidr": "10.0.0.0/8", "except": ["10.99.0.0/16"]}],
                 "egress": [{"protocol": "UDP", "port": 53, "cidr": "10.43.0.0/16"}],
             }},
            {},
        )
        np_spec = fw[0]["spec"]
        self.assertEqual(np_spec["policyTypes"], ["Ingress", "Egress"])
        self.assertEqual(np_spec["ingress"][0]["ports"][0]["endPort"], 8080)
        self.assertEqual(np_spec["ingress"][0]["from"][0]["ipBlock"]["except"], ["10.99.0.0/16"])
        self.assertEqual(np_spec["egress"][0]["ports"][0], {"protocol": "UDP", "port": 53})
        with self.assertRaises(ValueError):
            cd.render_manifests(
                {"id": "res_fw_bad", "org_id": "acme", "project_id": "app", "kind": "firewall",
                 "name": "bad-fw", "desired_state": "running", "spec": {
                     "ingress": [{"protocol": "TCP", "port": 8080, "endPort": 8000}],
                 }},
                {},
            )
        # Bare-string except / postgres extensions must be rejected; string "false" allowSmtpPort25 stays blocked
        with self.assertRaises(ValueError):
            cd.render_manifests(
                {"id": "res_fw_bad2", "org_id": "acme", "project_id": "app", "kind": "firewall",
                 "name": "bad-fw2", "desired_state": "running", "spec": {
                     "ingress": [{"protocol": "TCP", "port": 80, "cidr": "10.0.0.0/8", "except": "10.1.0.0/16"}],
                 }},
                {},
            )
        eip_docs = cd.render_manifests(
            {"id": "res_eip_smtp", "org_id": "acme", "project_id": "app", "kind": "public_ip",
             "name": "edge-ip", "desired_state": "running", "spec": {"allowSmtpPort25": "false"}},
            {},
        )
        self.assertEqual(eip_docs[0]["metadata"]["annotations"]["swirl-cloud.io/block-smtp-port-25"], "true")
        with self.assertRaises(ValueError):
            cd.render_manifests(
                {"id": "res_pg_bad_ext", "org_id": "acme", "project_id": "app", "kind": "postgres",
                 "name": "db", "desired_state": "running", "spec": {"extensions": "pgvector"}},
                cloud_sizes.list_sizes("postgres")[0],
            )


class DriverCapabilitiesApiTests(unittest.TestCase):
    def test_endpoint_reports_sandbox_driver(self):
        spec = importlib.util.spec_from_file_location("cloud_api_driver_mod", ROOT / "scripts/cloud-api.py")
        api_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(api_mod)
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(str(pathlib.Path(tmp) / "a.db"), driver=cd.InMemoryCozystackDriver())
            srv = api_mod.ThreadingHTTPServer(("127.0.0.1", 0),
                                              api_mod.make_handler(plane, {"tok": {"actor": "a", "role": "viewer"}}))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                req = Request(f"http://127.0.0.1:{srv.server_address[1]}/v1/driver/capabilities",
                              headers={"Authorization": "Bearer tok"})
                with urlopen(req, timeout=10) as resp:
                    body = json.loads(resp.read())
                self.assertEqual(body["driver"], "memory")
                self.assertTrue(body["kinds"]["vm"]["available"])

                # /v1/drift/status populates cached drift report & Prometheus drift gauges
                req_d = Request(f"http://127.0.0.1:{srv.server_address[1]}/v1/drift/status",
                                headers={"Authorization": "Bearer tok"})
                with urlopen(req_d, timeout=10) as resp_d:
                    drift_body = json.loads(resp_d.read())
                self.assertTrue(drift_body["available"])
                self.assertTrue(drift_body["in_sync"])
                self.assertEqual(drift_body["missing_in_driver"], [])
                self.assertIn("checked_at", drift_body)

                metrics_txt = plane.prometheus_metrics()
                self.assertIn("swirl_cloud_cp_drift_in_sync 1", metrics_txt)
                self.assertIn("swirl_cloud_cp_drift_missing_resources 0", metrics_txt)
                self.assertIn("swirl_cloud_cp_drift_orphaned_resources 0", metrics_txt)
                self.assertIn("swirl_cloud_cp_drift_last_check_timestamp_seconds ", metrics_txt)

                # Permanent OpenMetrics / promtool lint guard: every metric must have
                # matching # HELP + # TYPE and no gauge may end with _total.
                helps, types = set(), {}
                for raw_ln in metrics_txt.splitlines():
                    ln = raw_ln.strip()
                    if not ln:
                        continue
                    if ln.startswith("# HELP "):
                        helps.add(ln.split()[2])
                    elif ln.startswith("# TYPE "):
                        parts = ln.split()
                        types[parts[2]] = parts[3]
                        if parts[3] == "gauge":
                            self.assertFalse(
                                parts[2].endswith("_total"),
                                f"Prometheus gauge {parts[2]} must not end with _total",
                            )
                    elif not ln.startswith("#"):
                        metric_name = ln.split("{", 1)[0].split()[0]
                        self.assertIn(metric_name, types, f"Missing # TYPE for {metric_name}")
                        self.assertIn(metric_name, helps, f"Missing # HELP for {metric_name}")

                # Simulate orphaned driver resource and verify background worker detects drift
                plane.driver.applied["res_orphan_99"] = [{"kind": "Service"}]
                stop_ev = api_mod.start_drift_sweep_worker(plane, interval_seconds=1)
                try:
                    import time
                    for _ in range(30):
                        st = plane.last_drift_status()
                        if st and not st["in_sync"]:
                            break
                        time.sleep(0.05)
                    self.assertFalse(plane.last_drift_status()["in_sync"])
                    self.assertEqual(plane.last_drift_status()["orphaned_in_driver"], ["res_orphan_99"])
                    drift_metrics = plane.prometheus_metrics()
                    self.assertIn("swirl_cloud_cp_drift_in_sync 0", drift_metrics)
                    self.assertIn("swirl_cloud_cp_drift_orphaned_resources 1", drift_metrics)
                finally:
                    stop_ev.set()
            finally:
                srv.shutdown()
                srv.server_close()
                plane.close()

    def test_live_vpn_and_dev_workspace_apply_through_kubectl_driver(self):
        import base64
        from urllib.error import HTTPError
        spec = importlib.util.spec_from_file_location("cloud_api_vpn_ws_mod", ROOT / "scripts/cloud-api.py")
        api_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(api_mod)
        api = FakeKubeApi({"external-secrets.io/v1"})
        driver = cd.KubectlCozystackDriver(client=api)
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(str(pathlib.Path(tmp) / "live.db"), driver=driver)
            srv = api_mod.ThreadingHTTPServer(
                ("127.0.0.1", 0),
                api_mod.make_handler(plane, {
                    "dev": {"actor": "alice", "role": "developer"},
                    "ro": {"actor": "bob", "role": "viewer"},
                }),
            )
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                base = f"http://127.0.0.1:{srv.server_address[1]}"
                pk1 = base64.b64encode(b"\x11" * 32).decode()
                pk2 = base64.b64encode(b"\x22" * 32).decode()
                vpn_payload = json.dumps({
                    "name": "hq-paris",
                    "project_cidr": "10.42.0.0/24",
                    "remote_cidrs": ["192.168.10.0/24"],
                    "peer_public_key": pk1,
                    "local_public_key": pk2,
                    "peer_endpoint": "vpn.hq.example:51820",
                    "apply": True,
                }).encode()
                # Viewer cannot apply live VPN
                with self.assertRaises(HTTPError) as ctx:
                    urlopen(Request(f"{base}/v1/projects/acme/app/vpn/compile", data=vpn_payload,
                                    headers={"Authorization": "Bearer ro", "Content-Type": "application/json"}, method="POST"), timeout=10)
                self.assertEqual(ctx.exception.code, 403)
                ctx.exception.close()
                # Developer applies all 5 WireGuard manifests into tenant-acme-app
                with urlopen(Request(f"{base}/v1/projects/acme/app/vpn/compile", data=vpn_payload,
                                     headers={"Authorization": "Bearer dev", "Content-Type": "application/json"}, method="POST"), timeout=10) as r:
                    vbody = json.loads(r.read())
                self.assertTrue(vbody["applied"])
                self.assertEqual(vbody["applied_count"], 5)
                self.assertIn("/apis/external-secrets.io/v1/namespaces/tenant-acme-app/externalsecrets/vpn-hq-paris-keys", api.objects)
                self.assertIn("/apis/apps/v1/namespaces/tenant-acme-app/deployments/vpn-hq-paris", api.objects)

                # Developer applies all 4 code-server dev workspace manifests into tenant-acme-app
                ws_payload = json.dumps({
                    "developer": "alice",
                    "repo_url": "https://git.example.eu/acme/app.git",
                    "size": "small",
                    "apply": True,
                }).encode()
                with urlopen(Request(f"{base}/v1/projects/acme/app/workspaces/compile", data=ws_payload,
                                     headers={"Authorization": "Bearer dev", "Content-Type": "application/json"}, method="POST"), timeout=10) as r:
                    wbody = json.loads(r.read())
                self.assertTrue(wbody["applied"])
                self.assertEqual(wbody["applied_count"], 4)
                self.assertIn("/apis/apps/v1/namespaces/tenant-acme-app/statefulsets/cde-alice", api.objects)
                self.assertIn("/apis/external-secrets.io/v1/namespaces/tenant-acme-app/externalsecrets/cde-alice-env", api.objects)

                # Cloud Firewall NetworkPolicy live apply: viewer denied (403), developer applies to tenant-acme-app
                fw_payload = json.dumps({
                    "name": "web-sg",
                    "ingress_rules": [{"protocol": "TCP", "port": 8080, "cidr": "10.42.0.0/16"}],
                    "egress_rules": [{"protocol": "TCP", "port": 443, "cidr": "0.0.0.0/0"}],
                    "apply": True,
                }).encode()
                with self.assertRaises(HTTPError) as fw_ctx:
                    urlopen(Request(f"{base}/v1/projects/acme/app/firewalls/compile", data=fw_payload,
                                    headers={"Authorization": "Bearer ro", "Content-Type": "application/json"}, method="POST"), timeout=10)
                self.assertEqual(fw_ctx.exception.code, 403)
                fw_ctx.exception.close()
                with urlopen(Request(f"{base}/v1/projects/acme/app/firewalls/compile", data=fw_payload,
                                     headers={"Authorization": "Bearer dev", "Content-Type": "application/json"}, method="POST"), timeout=10) as r:
                    fbody = json.loads(r.read())
                self.assertTrue(fbody["applied"])
                self.assertEqual(fbody["applied_count"], 1)
                self.assertIn("/apis/networking.k8s.io/v1/namespaces/tenant-acme-app/networkpolicies/sg-web-sg", api.objects)

                # Telemetry Drain live apply: viewer denied (403), developer applies 3 manifests to tenant-acme-app
                dr_payload = json.dumps({
                    "name": "siem-otlp",
                    "drain_type": "otlp-http",
                    "endpoint_url": "https://siem.example.eu:4318/v1/logs",
                    "allowed_egress_hosts": ["siem.example.eu"],
                    "signals": ["logs"],
                    "apply": True,
                }).encode()
                with self.assertRaises(HTTPError) as dr_ctx:
                    urlopen(Request(f"{base}/v1/projects/acme/app/drains", data=dr_payload,
                                    headers={"Authorization": "Bearer ro", "Content-Type": "application/json"}, method="POST"), timeout=10)
                self.assertEqual(dr_ctx.exception.code, 403)
                dr_ctx.exception.close()
                with urlopen(Request(f"{base}/v1/projects/acme/app/drains", data=dr_payload,
                                     headers={"Authorization": "Bearer dev", "Content-Type": "application/json"}, method="POST"), timeout=10) as r:
                    dbody = json.loads(r.read())
                self.assertTrue(dbody["applied"])
                self.assertEqual(dbody["applied_count"], 3)
                self.assertIn("/api/v1/namespaces/tenant-acme-app/configmaps/drain-siem-otlp", api.objects)
                self.assertIn("/apis/external-secrets.io/v1/namespaces/tenant-acme-app/externalsecrets/drain-siem-otlp-credentials", api.objects)
                self.assertIn("/apis/networking.k8s.io/v1/namespaces/tenant-acme-app/networkpolicies/drain-siem-otlp-egress", api.objects)

                # Developer applies air-gapped vLLM serving manifests into tenant-acme-app
                ai_payload = json.dumps({
                    "model_id": "mistral-small-3.1-24b",
                    "quantization": "q4_k_m",
                    "air_gapped": True,
                    "commercial_project": True,
                    "apply": True,
                }).encode()
                with urlopen(Request(f"{base}/v1/projects/acme/app/ai/deploy-model", data=ai_payload,
                                     headers={"Authorization": "Bearer dev", "Content-Type": "application/json"}, method="POST"), timeout=10) as r:
                    abody = json.loads(r.read())
                self.assertTrue(abody["applied"])
                self.assertEqual(abody["applied_count"], 2)
                self.assertIn("/apis/apps/v1/namespaces/tenant-acme-app/deployments/llm-mistral-small-3-1-24b", api.objects)
                self.assertIn("/apis/networking.k8s.io/v1/namespaces/tenant-acme-app/networkpolicies/llm-mistral-small-3-1-24b-airgap", api.objects)

                # Drift sweep remains 100% in sync (VPN/workspace/vLLM objects are not treated as orphan resources)
                self.assertTrue(plane.reconcile_drift(actor="root", role="owner")["in_sync"])

                # Guard refuses cross-namespace or unlabelled manifests directly on driver
                with self.assertRaises(ValueError):
                    driver.apply_tenant_manifests("acme", "app", [{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "x", "namespace": "infra", "labels": {"app.kubernetes.io/managed-by": "swirl-cloud-control-plane"}}}])
                with self.assertRaises(ValueError):
                    driver.apply_tenant_manifests("acme", "app", [{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "x", "namespace": "tenant-acme-app"}}])

                actions = [e["action"] for e in plane.list_audit_events("acme", "app", actor="alice", role="viewer")]
                self.assertIn("vpn.apply", actions)
                self.assertIn("dev_workspace.apply", actions)
                self.assertIn("ai.model.apply", actions)
            finally:
                srv.shutdown()
                srv.server_close()
                plane.close()

    def test_vmware_migration_live_apply_gates_blockers_and_applies_cdi_kubevirt(self):
        from urllib.error import HTTPError
        spec = importlib.util.spec_from_file_location("cloud_api_vmware_mod", ROOT / "scripts/cloud-api.py")
        api_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(api_mod)
        api = FakeKubeApi({"kubevirt.io/v1", "cdi.kubevirt.io/v1beta1"})
        driver = cd.KubectlCozystackDriver(client=api)
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(str(pathlib.Path(tmp) / "vmw.db"), driver=driver)
            srv = api_mod.ThreadingHTTPServer(
                ("127.0.0.1", 0),
                api_mod.make_handler(plane, {"dev": {"actor": "alice", "role": "developer"}}),
            )
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                base = f"http://127.0.0.1:{srv.server_address[1]}"
                # Blocker (RDM) refuses live apply with 409
                blocked = json.dumps({
                    "org_id": "acme", "project_id": "mig", "apply": True,
                    "vms": [{"name": "legacy-rdm", "guest_os": "Ubuntu 24.04", "vcpus": 2, "memory_mib": 4096, "disks_gib": [50], "has_rdm": True}],
                }).encode()
                with self.assertRaises(HTTPError) as ctx:
                    urlopen(Request(f"{base}/v1/migrations/vmware/plan", data=blocked,
                                    headers={"Authorization": "Bearer dev", "Content-Type": "application/json"}, method="POST"), timeout=10)
                self.assertEqual(ctx.exception.code, 409)
                ctx.exception.close()

                # Clean VM with VDDK params applies CDI DataVolume + KubeVirt VirtualMachine
                ok_req = json.dumps({
                    "org_id": "acme", "project_id": "mig", "apply": True,
                    "vcenter_url": "https://vcenter.corp.example",
                    "vcenter_secret_ref": "vcenter-creds",
                    "vcenter_thumbprint": "AA:BB:CC",
                    "vms": [{"name": "erp-app", "guest_os": "Ubuntu 24.04", "vcpus": 2, "memory_mib": 4096, "disks_gib": [50, 100]}],
                }).encode()
                with urlopen(Request(f"{base}/v1/migrations/vmware/plan", data=ok_req,
                                     headers={"Authorization": "Bearer dev", "Content-Type": "application/json"}, method="POST"), timeout=10) as r:
                    body = json.loads(r.read())
                self.assertTrue(body["applied"])
                self.assertEqual(body["applied_count"], 3)
                dv = api.objects["/apis/cdi.kubevirt.io/v1beta1/namespaces/tenant-acme-mig/datavolumes/erp-app-root"]
                self.assertEqual(dv["spec"]["source"]["vddk"]["url"], "https://vcenter.corp.example")
                self.assertEqual(dv["spec"]["source"]["vddk"]["secretRef"], "vcenter-creds")
                self.assertIn("/apis/kubevirt.io/v1/namespaces/tenant-acme-mig/virtualmachines/erp-app", api.objects)
                actions = [e["action"] for e in plane.list_audit_events("acme", "mig", actor="alice", role="viewer")]
                self.assertIn("vmware.migration.apply", actions)
            finally:
                srv.shutdown()
                srv.server_close()
                plane.close()

    def test_kueue_training_live_apply_gates_crd_and_applies_tenant_objects(self):
        from urllib.error import HTTPError
        spec = importlib.util.spec_from_file_location("cloud_api_kueue_mod", ROOT / "scripts/cloud-api.py")
        api_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(api_mod)
        api = FakeKubeApi({"batch/v1"})  # Kueue CRD missing initially
        driver = cd.KubectlCozystackDriver(client=api)
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(str(pathlib.Path(tmp) / "trn.db"), driver=driver)
            srv = api_mod.ThreadingHTTPServer(
                ("127.0.0.1", 0),
                api_mod.make_handler(plane, {
                    "dev": {"actor": "alice", "role": "developer"},
                    "ro": {"actor": "bob", "role": "viewer"},
                }),
            )
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                base = f"http://127.0.0.1:{srv.server_address[1]}"
                payload = json.dumps({
                    "name": "mistral-legal-lora",
                    "base_model": "mistral-small-3.1-24b",
                    "dataset_uri": "s3://acme-ml/legal.jsonl",
                    "gpus": 2,
                    "apply": True,
                }).encode()
                # Viewer cannot apply live training job
                with self.assertRaises(HTTPError) as ctx:
                    urlopen(Request(f"{base}/v1/projects/acme/ml/ai/training/compile", data=payload,
                                    headers={"Authorization": "Bearer ro", "Content-Type": "application/json"}, method="POST"), timeout=10)
                self.assertEqual(ctx.exception.code, 403)
                ctx.exception.close()
                # Missing kueue.x-k8s.io/v1beta1 refuses with 503
                with self.assertRaises(HTTPError) as ctx:
                    urlopen(Request(f"{base}/v1/projects/acme/ml/ai/training/compile", data=payload,
                                    headers={"Authorization": "Bearer dev", "Content-Type": "application/json"}, method="POST"), timeout=10)
                self.assertEqual(ctx.exception.code, 503)
                ctx.exception.close()

                # Once Kueue CRD is served, LocalQueue + Job apply cleanly and ClusterQueue is skipped
                api.served.add("kueue.x-k8s.io/v1beta1")
                driver._api_cache.clear()
                with urlopen(Request(f"{base}/v1/projects/acme/ml/ai/training/compile", data=payload,
                                     headers={"Authorization": "Bearer dev", "Content-Type": "application/json"}, method="POST"), timeout=10) as r:
                    body = json.loads(r.read())
                self.assertTrue(body["applied"])
                self.assertEqual(body["applied_count"], 2)
                self.assertEqual(body["skipped_cluster_scoped"], ["ClusterQueue/swirl-gpu-fairshare"])
                self.assertIn("/apis/kueue.x-k8s.io/v1beta1/namespaces/tenant-acme-ml/localqueues/ml-gpu-queue", api.objects)
                self.assertIn("/apis/batch/v1/namespaces/tenant-acme-ml/jobs/mistral-legal-lora", api.objects)
                self.assertTrue(plane.reconcile_drift(actor="root", role="owner")["in_sync"])
                actions = [e["action"] for e in plane.list_audit_events("acme", "ml", actor="alice", role="viewer")]
                self.assertIn("ai.training.apply", actions)
            finally:
                srv.shutdown()
                srv.server_close()
                plane.close()

    def test_network_manifest_scopes_dns_egress_and_rejects_string_nat_outgoing(self):
        net_res = {
            "id": "net-1", "org_id": "acme", "project_id": "app",
            "kind": "network", "name": "vpc-1", "spec": {"cidr": "10.240.0.0/24", "natOutgoing": False},
        }
        docs = cd.render_manifests(net_res, {})
        self.assertIs(docs[0]["spec"]["natOutgoing"], False)
        dns_to = docs[1]["spec"]["egress"][1]["to"][0]
        self.assertEqual(dns_to["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"], "kube-system")
        self.assertEqual(dns_to["podSelector"]["matchLabels"]["k8s-app"], "kube-dns")
        with self.assertRaises(ValueError):
            cd.render_manifests({**net_res, "spec": {"cidr": "10.240.0.0/24", "natOutgoing": "false"}}, {})
        with self.assertRaises(ValueError):
            cd.render_manifests(
                {"id": "vm-1", "org_id": "acme", "project_id": "app", "kind": "vm", "name": "web", "spec": {"volumeIds": "vol-1"}},
                {"vcpu": 2, "memoryMiB": 4096, "diskGiB": 40},
            )


if __name__ == "__main__":
    unittest.main()
