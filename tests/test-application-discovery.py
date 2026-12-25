#!/usr/bin/env python3
"""Grafana's application discovery (k8s/platform/application-observability.yaml)
imports an application's own Kibana saved objects from a ConfigMap labelled
swirl-cloud.io/kibana-saved-objects, so applications need no Kibana credential.
Only dashboards, searches, visualizations and lens objects named after the
Argo CD application that deployed the ConfigMap are imported: never another
application's, the platform's own objects or the ones discovery generates, and
nothing from a ConfigMap Argo CD did not deploy. The platform's list of its own
objects matches every saved object the platform imports."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]

DRIVER = r"""
import { applicationSavedObjects, kibanaObjects, reconcile, PLATFORM_OBJECT_IDS, SAVED_OBJECTS_LABEL } from './discovery.mjs';

const line = object => JSON.stringify(object);
const configMap = (name, tracking, ndjson, namespace = 'apps') => ({
  metadata: { namespace, name, labels: { [SAVED_OBJECTS_LABEL]: 'true' },
              annotations: tracking ? { 'argocd.argoproj.io/tracking-id': tracking } : {} },
  data: { 'objects.ndjson': ndjson.map(line).join('\n') + '\n', 'README.md': 'ignored' },
});
const own = [
  { type: 'dashboard', id: 'indezy-logs', attributes: {} },
  { type: 'search', id: 'indezy-errors', attributes: {} },
  { type: 'lens', id: 'indezy', attributes: {} },
];
const foreign = [
  { type: 'index-pattern', id: 'kubernetes-container-logs', attributes: {} },
  { type: 'dashboard', id: 'thoughty-logs', attributes: {} },
  { type: 'dashboard', id: 'indezyx-logs', attributes: {} },
  { type: 'config', id: 'indezy-settings', attributes: {} },
];
const result = {};
result.mine = applicationSavedObjects(configMap('indezy-kibana', 'indezy:/ConfigMap:apps/indezy-kibana', [...own, ...foreign]));
result.broken = applicationSavedObjects({ ...configMap('indezy-kibana', 'indezy:/ConfigMap:apps/indezy-kibana', []),
  data: { 'objects.ndjson': '{not json\n' } });
result.untracked = applicationSavedObjects(configMap('indezy-kibana', null, own));
result.elsewhere = applicationSavedObjects(configMap('indezy-kibana', 'indezy:/ConfigMap:apps/another', own));
result.platformName = applicationSavedObjects(configMap('k', 'kubernetes:/ConfigMap:apps/k',
  [{ type: 'search', id: 'kubernetes-events' }, { type: 'search', id: 'kubernetes-own' }]));
result.generatedName = applicationSavedObjects(configMap('a', 'apps:/ConfigMap:apps/a',
  [{ type: 'dashboard', id: 'apps-0123456789abcdef0123-logs' }]));
result.platformIds = [...PLATFORM_OBJECT_IDS].sort();

// reconcile lists labelled ConfigMaps in every application namespace and imports
// each one's own objects once (until they change or five minutes pass).
const requests = [];
const kubernetes = { async list(path) {
  requests.push(path);
  if (path === '/api/v1/namespaces') return [{ metadata: { name: 'apps' } },
    { metadata: { name: 'apps-int', labels: { 'swirl-cloud.io/application-workloads': 'true' } } },
    { metadata: { name: 'infra' } }];
  if (path.startsWith('/api/v1/namespaces/apps/configmaps')) return [configMap('indezy-kibana', 'indezy:/ConfigMap:apps/indezy-kibana', [...own, foreign[0]])];
  if (path.startsWith('/api/v1/namespaces/apps-int/configmaps')) return [configMap('x', 'shop-int:/ConfigMap:apps-int/x',
    [{ type: 'dashboard', id: 'shop-int-logs' }], 'apps-int')];
  return [];
} };
const imports = [];
const kibana = { async pruneObjects() {}, async importObjects(objects) { imports.push(objects.map(object => object.id)); } };
const imported = new Map();
const directory = process.argv[2];
const first = await reconcile({ kubernetes, kibana, directory, kibanaUrl: 'https://kibana.example', imported, now: 0 });
const again = await reconcile({ kubernetes, kibana, directory, kibanaUrl: 'https://kibana.example', imported, now: 1000 });
result.configMapRequests = requests.filter(path => path.includes('/configmaps'));
result.imports = imports;
result.errors = [first.errors, again.errors];
result.kibanaSample = kibanaObjects({
  uid: 'apps-0123456789abcdef0123',
  namespace: 'apps',
  name: 'demo-shop',
  workloads: ['demo-shop-api', 'demo-shop-web'],
  patterns: ['demo-shop-api', 'demo-shop-api-.*', 'demo-shop-web', 'demo-shop-web-.*'],
});
console.log(JSON.stringify(result));
"""


@unittest.skipUnless(shutil.which("node"), "node is needed")
class ApplicationDiscovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        document = next(item for item in yaml.safe_load_all((ROOT / "k8s/platform/application-observability.yaml").read_text())
                        if item and item["kind"] == "ConfigMap" and item["metadata"]["name"] == "application-observability-discovery")
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "discovery.mjs").write_text(document["data"]["discovery.mjs"])
            (Path(directory) / "driver.mjs").write_text(DRIVER)
            result = subprocess.run(["node", "driver.mjs", str(Path(directory) / "dashboards")], cwd=directory,
                                    capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise AssertionError(result.stderr)
        cls.result = json.loads(result.stdout)

    def test_only_the_applications_own_objects_are_imported(self):
        mine = self.result["mine"]
        self.assertEqual("indezy", mine["owner"])
        self.assertEqual(["indezy-logs", "indezy-errors", "indezy"], [object["id"] for object in mine["objects"]])
        self.assertEqual(["index-pattern/kubernetes-container-logs", "dashboard/thoughty-logs",
                          "dashboard/indezyx-logs", "config/indezy-settings"], mine["skipped"])
        self.assertEqual(([], ["objects.ndjson: invalid JSON"]), (self.result["broken"]["objects"], self.result["broken"]["skipped"]))

    def test_nothing_is_imported_from_a_configmap_argo_cd_did_not_deploy(self):
        for case in ("untracked", "elsewhere"):
            with self.subTest(case=case):
                self.assertEqual((None, []), (self.result[case]["owner"], self.result[case]["objects"]))

    def test_an_application_named_like_platform_objects_cannot_replace_them(self):
        self.assertEqual(["kubernetes-own"], [object["id"] for object in self.result["platformName"]["objects"]])
        self.assertEqual(["search/kubernetes-events"], self.result["platformName"]["skipped"])
        self.assertEqual([], self.result["generatedName"]["objects"])

    def test_the_platform_list_covers_every_object_the_platform_imports(self):
        ids = set()
        for path in sorted(path for group in ("base", "datastores", "platform", "corp", "addons")
                           for path in (ROOT / "k8s" / group).glob("*.yaml")):
            for document in yaml.safe_load_all(path.read_text()):
                if isinstance(document, dict) and document.get("kind") == "ConfigMap" and path.name != "application-observability.yaml":
                    for key, value in (document.get("data") or {}).items():
                        if key.endswith(".ndjson"):
                            ids.update(json.loads(line)["id"] for line in value.splitlines() if line.strip())
        self.assertEqual(sorted(ids), self.result["platformIds"])

    def test_reconcile_imports_each_configmap_once_from_application_namespaces(self):
        self.assertEqual(["/api/v1/namespaces/apps/configmaps?labelSelector=swirl-cloud.io%2Fkibana-saved-objects%3Dtrue",
                          "/api/v1/namespaces/apps-int/configmaps?labelSelector=swirl-cloud.io%2Fkibana-saved-objects%3Dtrue"],
                         self.result["configMapRequests"][:2])
        self.assertEqual([["indezy-logs", "indezy-errors", "indezy"], ["shop-int-logs"]], self.result["imports"])
        for errors in self.result["errors"]:
            self.assertEqual(["apps/indezy-kibana: not imported: index-pattern/kubernetes-container-logs"], errors)

    def test_application_kibana_dashboard_includes_kubernetes_events_panel(self):
        objects = self.result["kibanaSample"]
        by_type_id = {(o["type"], o["id"]): o for o in objects}
        uid = "apps-0123456789abcdef0123-logs"
        events = by_type_id[("search", f"{uid}-events")]
        self.assertEqual([{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                           "type": "index-pattern", "id": "kubernetes-events"}], events["references"])
        event_source = json.loads(events["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"])
        self.assertEqual(
            [{"term": {"involvedObject.namespace": "apps"}},
             {"regexp": {"involvedObject.name": {"value": "demo-shop-api|demo-shop-api-.*|demo-shop-web|demo-shop-web-.*", "flags": "NONE"}}}],
            event_source["filter"][0]["query"]["bool"]["filter"],
        )
        dashboard = by_type_id[("dashboard", uid)]
        self.assertIn({"name": "events", "type": "search", "id": f"{uid}-events"}, dashboard["references"])
        panels = json.loads(dashboard["attributes"]["panelsJSON"])
        self.assertIn("events", [p["panelRefName"] for p in panels])
        # Dashboard-level filter must stay empty so kubernetes.namespace_name does not hide involvedObject.namespace events.
        dash_source = json.loads(dashboard["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"])
        self.assertEqual([], dash_source["filter"])


if __name__ == "__main__":
    unittest.main()
