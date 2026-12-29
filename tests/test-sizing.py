#!/usr/bin/env python3
"""Guards for sizing profiles (TODO §26): standard renders exactly as before, a larger
profile applies every entry and records itself on the root Application, a manifest
that drifts from an entry fails the render, Helm and scripts/lib/sizing.py agree,
and volumes never shrink."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import install_inputs  # noqa: E402
import sizing  # noqa: E402

VALUES = {"publicDomain": "example.com", "internalDnsZone": "internal.example.com",
          "gitopsRepositoryURL": "https://example.com/swirl-cloud.git", "cloudflareAccessTeamName": "team",
          "appsEnabled": True, "deschedulerEnabled": True, "organizationName": "Example", "organizationSlug": "example"}


def render(chart=ROOT / "k8s", **values):
    with tempfile.NamedTemporaryFile("w", suffix=".json") as file:
        json.dump({**VALUES, **values}, file)
        file.flush()
        return subprocess.run(["helm", "template", "swirl-cloud", str(chart), "--namespace", "infra", "--skip-tests",
                               "--values", file.name], capture_output=True, text=True)


def documents(text):
    return {(d["kind"], d["metadata"].get("namespace", ""), d["metadata"]["name"]): d
            for d in yaml.safe_load_all(text) if d}


def container(document, name):
    return next(c for c in document["spec"]["template"]["spec"]["containers"] if c["name"] == name)


class Sizing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.default = render()
        cls.standard = render(sizingProfile="standard")
        cls.large = render(sizingProfile="large")
        for result in (cls.default, cls.standard, cls.large):
            if result.returncode:
                raise AssertionError(result.stderr)
        cls.docs = documents(cls.large.stdout)

    def test_standard_renders_exactly_as_without_a_profile(self):
        self.assertEqual(self.default.stdout, self.standard.stdout)

    def test_large_applies_resources_storage_and_service_settings(self):
        docs = self.docs
        self.assertEqual(container(docs[("Deployment", "infra", "gitlab")], "gitlab")["resources"]["limits"],
                         {"cpu": "6", "memory": "16Gi", "ephemeral-storage": "8Gi"},
                         "the profile's limits merge into the manifest's, keeping its local disk limit")
        omnibus = next(e["value"] for e in container(docs[("Deployment", "infra", "gitlab")], "gitlab")["env"]
                       if e["name"] == "GITLAB_OMNIBUS_CONFIG")
        self.assertIn("puma['worker_processes'] = 4", omnibus)
        runner = docs[("ConfigMap", "gitlab-runners", "gitlab-runner-config")]["data"]["config.template.toml"]
        self.assertIn("concurrent = 6", runner)
        self.assertIn('memory_limit = "8Gi"', runner)
        self.assertIn('cpu_limit_overwrite_max_allowed = "8"', runner)
        self.assertIn('memory_limit_overwrite_max_allowed = "12Gi"', runner)
        self.assertEqual(docs[("PersistentVolumeClaim", "infra", "postgres-v18-pvc")]["spec"]["resources"]["requests"]
                         ["storage"], "20Gi")
        self.assertIn("shared_buffers=2GB", container(docs[("Deployment", "infra", "postgres")], "postgres")["args"])
        es = container(docs[("Deployment", "infra", "elasticsearch")], "elasticsearch")
        self.assertIn({"name": "ES_JAVA_OPTS", "value": "-Xms4g -Xmx4g"}, es["env"])
        self.assertIn("--storage.tsdb.retention.size=20GB",
                      container(docs[("Deployment", "infra", "prometheus")], "prometheus")["args"])
        logs = docs[("ConfigMap", "host-agents", "fluent-bit-config")]["data"]["ilm-policy.json"]
        self.assertIn('"min_age": "14d"', logs)
        self.assertEqual(container(docs[("DaemonSet", "host-agents", "fluent-bit")], "fluent-bit")["resources"]["limits"]["memory"], "1Gi")

    def test_a_profile_that_rewrites_a_config_map_restarts_its_consumer(self):
        # The log retention reaches Elasticsearch only when fluent-bit starts.
        def checksum(docs):
            return docs[("DaemonSet", "host-agents", "fluent-bit")]["spec"]["template"]["metadata"]["annotations"][
                "swirl-cloud.io/logging-agent"]
        self.assertNotEqual(checksum(self.docs), checksum(documents(self.standard.stdout)))

    def test_untouched_documents_keep_their_requests_and_the_root_application_records_the_profile(self):
        standard = documents(self.standard.stdout)
        self.assertEqual(container(self.docs[("Deployment", "infra", "vault-ui-theme")], "ui-theme")["resources"],
                         container(standard[("Deployment", "infra", "vault-ui-theme")], "ui-theme")["resources"])
        values = self.docs[("Application", "infra", "swirl-cloud")]["spec"]["source"]["helm"]["valuesObject"]
        self.assertEqual(values["sizingProfile"], "large")
        self.assertEqual(values["trivy-operator"]["operator"]["scanJobsConcurrentLimit"], 4)
        self.assertNotIn("sizingProfile", documents(self.standard.stdout)[("Application", "infra", "swirl-cloud")]
                         ["spec"]["source"]["helm"]["valuesObject"])

    def test_a_manifest_that_drifts_from_the_profile_fails_the_render(self):
        with tempfile.TemporaryDirectory() as directory:
            chart = Path(directory) / "k8s"
            shutil.copytree(ROOT / "k8s", chart)
            manifest = chart / "platform/gitlab.yaml"
            manifest.write_text(manifest.read_text().replace("puma['worker_processes'] = 2", "puma['worker_processes'] = 3"))
            result = render(chart, sizingProfile="large")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("must occur exactly once", result.stderr)

    def test_an_unknown_profile_fails(self):
        result = render(sizingProfile="huge")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("files/sizing/huge.yaml is missing", result.stderr)

    def test_scripts_apply_the_same_runner_text_as_helm(self):
        raw = next(d for d in yaml.safe_load_all((ROOT / "k8s/platform/gitlab-runner.yaml").read_text())
                   if d and d["kind"] == "ConfigMap")["data"]["config.template.toml"]
        sized = sizing.apply_replacements(raw, "platform/gitlab-runner.yaml", "ConfigMap/gitlab-runner-config", "large")
        rendered = self.docs[("ConfigMap", "gitlab-runners", "gitlab-runner-config")]["data"]["config.template.toml"]
        self.assertEqual(sized.replace("__INTERNAL_DNS_ZONE__", "internal.example.com"), rendered)

    def test_the_volume_check_sizes_claims_as_helm_does(self):
        for profile, result in (("standard", self.standard), ("large", self.large)):
            rendered = {f"{d['metadata'].get('namespace', 'infra')}/{d['metadata']['name']}": d["spec"]["resources"]["requests"]["storage"]
                        for d in yaml.safe_load_all(result.stdout) if d and d["kind"] == "PersistentVolumeClaim"}
            claims = sizing.rendered_claims(ROOT, profile)
            with self.subTest(profile=profile):
                self.assertEqual({name: rendered[name] for name in claims if name in rendered},
                                 {name: size for name, size in claims.items() if name in rendered})

    def test_volumes_never_shrink(self):
        live = {"infra/postgres-v18-pvc": "20Gi", "infra/gitlab-data": "40Gi"}
        self.assertEqual(sizing.shrinking({"infra/postgres-v18-pvc": "2Gi", "infra/gitlab-data": "150Gi"}, live),
                         [("infra/postgres-v18-pvc", "20Gi", "2Gi")])
        self.assertEqual(sizing.shrinking({"infra/postgres-v18-pvc": "20480Mi"}, live), [])

    def test_the_root_application_records_a_changed_profile_before_sized_manifests_apply(self):
        rendered = self.docs[("Application", "infra", "swirl-cloud")]
        standard = documents(self.standard.stdout)[("Application", "infra", "swirl-cloud")]
        values = rendered["spec"]["source"]["helm"]["valuesObject"]
        self.assertEqual(sizing.recording_patch(standard, rendered)["spec"]["source"]["helm"]["valuesObject"],
                         {"sizingProfile": "large", "trivy-operator": values["trivy-operator"]})
        self.assertIsNone(sizing.recording_patch(rendered, rendered))
        self.assertEqual(sizing.recording_patch(rendered, standard)["spec"]["source"]["helm"]["valuesObject"],
                         {"sizingProfile": None, "trivy-operator": None})

    def test_the_large_profile_raises_the_pods_per_node_within_a_node_pod_range(self):
        self.assertIsNone(sizing.kubelet_max_pods("standard"))
        self.assertEqual(sizing.kubelet_max_pods("large"), 200)
        for profile in sizing.available():
            self.assertLessEqual(sizing.kubelet_max_pods(profile) or 110, install_inputs.MAX_PODS_PER_NODE, profile)
        self.assertIn("200 on large", install_inputs.BY_NAME["KUBELET_MAX_PODS"].help)
        for profile, printed in (("large", "200\n"), ("standard", "\n")):
            result = subprocess.run([sys.executable, str(ROOT / "scripts/lib/sizing.py"), "kubelet-max-pods",
                                     "--profile", profile], capture_output=True, text=True)
            self.assertEqual((result.returncode, result.stdout), (0, printed), result.stderr)
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "k8s/files/sizing").mkdir(parents=True)
            (Path(directory) / "k8s/files/sizing/odd.yaml").write_text("node: {kubeletMaxPods: many}\n")
            with self.assertRaises(sizing.SizingError):
                sizing.kubelet_max_pods("odd", Path(directory))

    def test_the_suggestion_and_the_installer_choices_follow_the_profiles(self):
        self.assertEqual(sizing.suggested(threads=16, memory_gib=125), "large")
        self.assertEqual(sizing.suggested(threads=8, memory_gib=125), "standard")
        self.assertEqual(sizing.suggested(threads=16, memory_gib=31), "standard")
        self.assertEqual(set(install_inputs.BY_NAME["SIZING_PROFILE"].choices), set(sizing.available()))
        with self.assertRaises(sizing.SizingError):
            sizing.load("../values")



class VolumeCheck(unittest.TestCase):
    """The installer's volume check, without Helm: the profile's sizes count, not the manifests' own."""

    def test_a_rerun_on_the_installed_profile_shrinks_nothing(self):
        live = sizing.rendered_claims(ROOT, "large")
        self.assertEqual(live["infra/gitlab-data"], "150Gi")
        self.assertEqual(sizing.shrinking(sizing.rendered_claims(ROOT, "large"), live), [])

    def test_a_smaller_profile_is_refused(self):
        live = sizing.rendered_claims(ROOT, "large")
        problems = dict((name, (was, now)) for name, was, now in sizing.shrinking(sizing.rendered_claims(ROOT, "standard"), live))
        self.assertEqual(problems["infra/gitlab-data"], ("150Gi", "40Gi"))
        self.assertEqual(problems["infra/postgres-v18-pvc"], ("20Gi", "2Gi"))

    def test_every_profile_storage_entry_names_a_claim(self):
        claims = {name.split("/", 1)[1] for name in sizing.rendered_claims(ROOT, sizing.STANDARD)}
        for profile in sizing.available():
            for path, entries in sizing.load(profile)["manifests"].items():
                for key, entry in entries.items():
                    if "storage" in entry:
                        with self.subTest(profile=profile, path=path, key=key):
                            self.assertTrue(key.startswith("PersistentVolumeClaim/"))
                            self.assertIn(key.split("/", 1)[1], claims)

    def test_the_command_uses_the_chosen_profile(self):
        live = sizing.rendered_claims(ROOT, "large")
        for argv, environment, code in ((["--profile", "large"], {}, 0), ([], {"SIZING_PROFILE": "large"}, 0),
                                        (["--profile", "standard"], {"SIZING_PROFILE": "large"}, 1), ([], {}, 1)):
            with self.subTest(argv=argv, environment=environment), \
                    unittest.mock.patch.object(sizing, "live_claims", return_value=live), \
                    unittest.mock.patch.dict(sizing.os.environ, environment, clear=True), \
                    unittest.mock.patch.object(sys, "argv", ["sizing.py", "check-volumes", "--root", str(ROOT), *argv]), \
                    unittest.mock.patch("sys.stderr", new_callable=__import__("io").StringIO) as err:
                self.assertEqual(sizing.main(), code)
                if code:
                    self.assertIn("infra/gitlab-data is 150Gi; the selected profile renders 40Gi", err.getvalue())


if __name__ == "__main__":
    unittest.main()
