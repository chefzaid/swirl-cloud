#!/usr/bin/env python3
"""Sonar discovery (k8s/platform/sonar-apps-discovery.yaml) analyzes the platform's
own repository like an application's: the CronJob names it from the platform
identity, and reconcile accepts its sonar-project.properties without a project key,
because the repository names no installation and its CI derives the key from the
GitLab project path. An application must still declare its key, a declared key
must match, and a missing properties file is an error."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "k8s/platform/sonar-apps-discovery.yaml"

DRIVER = r"""
import { reconcile } from './discovery.mjs';

const properties = JSON.parse(process.argv[2]);
const encode = text => ({ content: Buffer.from(text).toString('base64') });
const projects = Object.keys(properties);
const gitlab = {
  async call(method, path) {
    const name = decodeURIComponent(path.split('/')[1]);
    if (/^projects\/[^/]+$/.test(path)) return { id: projects.indexOf(name) + 1, name: name.split('/')[1],
      default_branch: 'main', visibility: 'public', builds_access_level: 'enabled' };
    const project = projects[Number(path.split('/')[1]) - 1];
    if (path.includes('/repository/files/sonar-project.properties')) {
      return properties[project] === null ? null : encode(properties[project]);
    }
    if (path.includes('/repository/files/.sonar-auto.json')) {
      return encode(JSON.stringify({ version: 1, job: 'quality:sonar', scanOnlyVariable: 'SONAR_SCAN_ONLY' }));
    }
    throw new Error(`unexpected GitLab ${method} ${path}`);
  },
  async pages(path) {
    if (path.endsWith('/variables')) return [{ key: 'SONAR_TOKEN', environment_scope: '*' }];
    return [];
  },
};
const sonar = { async call(method, path) {
  if (path.startsWith('api/projects/search')) return { components: [{ visibility: 'public' }] };
  if (path.startsWith('api/alm_settings/get_binding')) return { key: 'bound' };
  if (path.startsWith('api/project_analyses/search')) return { analyses: [{ date: new Date(0).toISOString() }] };
  throw new Error(`unexpected Sonar ${method} ${path}`);
} };
const logs = [];
const errors = await reconcile({ gitlab, sonar, projects, platform: 'acme/platform', now: 0, log: line => logs.push(line) });
console.log(JSON.stringify({ errors, logs }));
"""


def run(properties):
    document = next(item for item in yaml.safe_load_all(MANIFEST.read_text())
                    if item and item["kind"] == "ConfigMap" and item["metadata"]["name"] == "sonar-apps-discovery")
    with tempfile.TemporaryDirectory() as directory:
        (Path(directory) / "discovery.mjs").write_text(document["data"]["discovery.mjs"])
        (Path(directory) / "driver.mjs").write_text(DRIVER)
        result = subprocess.run(["node", "driver.mjs", json.dumps(properties)], cwd=directory,
                                capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise AssertionError(result.stderr)
    return json.loads(result.stdout)


WAIT_DRIVER = r"""
import { untilAnswering } from './discovery.mjs';

const tries = (failures, status) => {
  let calls = 0;
  return { calls: () => calls, async call() {
    calls += 1;
    if (calls <= failures) throw Object.assign(new Error('connect ECONNREFUSED'), status ? { status } : {});
    return {};
  } };
};
const late = tries(2);
const refused = tries(99);
const answering = tries(1, 503);
console.log(JSON.stringify({
  late: [await untilAnswering(late, 'version', 15, 0), late.calls()],
  refused: [await untilAnswering(refused, 'version', 4, 0), refused.calls()],
  answering: [await untilAnswering(answering, 'version', 15, 0), answering.calls()],
}));
"""


def run_wait():
    document = next(item for item in yaml.safe_load_all(MANIFEST.read_text())
                    if item and item["kind"] == "ConfigMap" and item["metadata"]["name"] == "sonar-apps-discovery")
    with tempfile.TemporaryDirectory() as directory:
        for name, text in document["data"].items():
            Path(directory, name).write_text(text)
        Path(directory, "wait.mjs").write_text(WAIT_DRIVER)
        result = subprocess.run(["node", "wait.mjs"], cwd=directory, capture_output=True, text=True, timeout=60, check=True)
        return json.loads(result.stdout)


@unittest.skipUnless(shutil.which("node"), "node is needed")
class StartUp(unittest.TestCase):
    def test_discovery_waits_for_gitlab_to_answer_before_its_projects(self):
        result = run_wait()
        self.assertEqual([True, 3], result["late"], "a route open after two refusals is waited for")
        self.assertEqual([False, 4], result["refused"], "the wait ends, then the run reports its errors as before")
        self.assertEqual([True, 1], result["answering"], "an HTTP error is an answer")
        self.assertIn("await untilAnswering(gitlab, 'version');", MANIFEST.read_text())


@unittest.skipUnless(shutil.which("node"), "node is needed")
class PlatformRepository(unittest.TestCase):
    def test_the_cronjob_names_the_platform_repository_from_the_identity(self):
        cronjob = next(item for item in yaml.safe_load_all(MANIFEST.read_text()) if item and item["kind"] == "CronJob")
        container = cronjob["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]
        env = {item["name"]: item.get("value") for item in container["env"]}
        self.assertEqual("__GITLAB_GROUP_PATH__/__GITLAB_PROJECT_NAME__", env["PLATFORM_REPOSITORY"])

    def test_only_the_platform_repository_may_leave_the_key_to_ci(self):
        result = run({"acme/platform": "sonar.sources=.\n", "acme/shop": "sonar.sources=src\n"})
        self.assertEqual(["acme/shop: sonar-project.properties must declare sonar.projectKey=acme:shop"], result["errors"])

    def test_a_declared_key_must_match_the_project(self):
        result = run({"acme/platform": "sonar.projectKey=other:platform\n", "acme/shop": " sonar.projectKey=acme:shop \n"})
        self.assertEqual(["acme/platform: sonar-project.properties must declare sonar.projectKey=acme:platform"],
                         result["errors"])
        result = run({"acme/platform": "sonar.projectKey=acme:platform\n", "acme/shop": "sonar.projectKey=acme:shop\n"})
        self.assertEqual([], result["errors"])

    def test_a_missing_properties_file_is_an_error(self):
        result = run({"acme/platform": None, "acme/shop": "sonar.projectKey=acme:shop\n"})
        self.assertEqual(["acme/platform: Missing sonar-project.properties"], result["errors"])


if __name__ == "__main__":
    unittest.main()
