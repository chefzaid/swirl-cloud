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
            finally:
                srv.shutdown()
                srv.server_close()
                plane.close()


if __name__ == "__main__":
    unittest.main()
