#!/usr/bin/env python3
"""Tests for ConfigMap cloud-control-plane-bundle packaging and stdlib-only container boot."""

import base64
import gzip
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/sync-cloud-control-plane-bundle.py"
SPEC = importlib.util.spec_from_file_location("sync_cloud_bundle", SCRIPT)
MOD = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MOD)


class SyncCloudBundleTest(unittest.TestCase):
    def test_bundle_configmap_runs_console_renderer_and_api_with_stdlib_only(self):
        cm = MOD.build_bundle_configmap(ROOT)
        self.assertEqual(cm["kind"], "ConfigMap")
        self.assertEqual(cm["metadata"]["name"], "cloud-control-plane-bundle")
        self.assertEqual(cm["metadata"]["namespace"], "infra")
        self.assertIn("cloud-api.py", cm["data"])
        self.assertIn("render-cloud-console.py", cm["data"])
        self.assertIn("cloud-sizes.json", cm["data"])
        self.assertIn("price-history.json", cm["data"])

        docs_cm = MOD.build_docs_configmap(ROOT)
        self.assertEqual(docs_cm["kind"], "ConfigMap")
        self.assertEqual(docs_cm["metadata"]["name"], "cloud-control-plane-docs")
        docs_bin = docs_cm.get("binaryData") or {}
        self.assertIn("addon-catalogue.json.gz", docs_bin)
        self.assertIn("ai-models.json.gz", docs_bin)
        self.assertIn("runtime-support.json.gz", docs_bin)
        self.assertIn("compliance-controls.json.gz", docs_bin)
        self.assertIn("help-docs.json.xz", docs_bin)
        self.assertIn("module-catalog.json.gz", docs_bin)
        mod_parsed = json.loads(gzip.decompress(base64.b64decode(docs_bin["module-catalog.json.gz"])).decode("utf-8"))
        self.assertGreaterEqual(len(mod_parsed["modules"]), 36)
        self.assertGreaterEqual(mod_parsed["summary"]["optInModules"], 33)
        import lzma
        docs_parsed = json.loads(lzma.decompress(base64.b64decode(docs_cm["binaryData"]["help-docs.json.xz"])).decode("utf-8"))
        self.assertTrue(any(a["id"] == "reference/cloud-catalogue-api" for a in docs_parsed["articles"]))

        # Guard Kubernetes 1 MiB ConfigMap ceiling on BOTH split ConfigMaps (< 750 KiB each)
        bundle_bytes = len(json.dumps(cm, separators=(",", ":")).encode("utf-8"))
        docs_bytes = len(json.dumps(docs_cm, separators=(",", ":")).encode("utf-8"))
        self.assertLess(bundle_bytes, 750_000, f"Core bundle ConfigMap too large: {bundle_bytes} bytes")
        self.assertLess(docs_bytes, 750_000, f"Docs ConfigMap too large: {docs_bytes} bytes")

        # Every ConfigMap key must be a valid flat Kubernetes key (no slashes)
        for key in list(cm["data"]) + list(docs_cm["data"]):
            self.assertNotIn("/", key)

        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / "app"
            docs_dir = Path(tmp) / "app-docs"
            console_dir = Path(tmp) / "console"
            app_dir.mkdir()
            docs_dir.mkdir()
            for key, content in cm["data"].items():
                (app_dir / key).write_text(content, encoding="utf-8")
            for key, b64 in (cm.get("binaryData") or {}).items():
                (app_dir / key).write_bytes(base64.b64decode(b64))
            for key, content in docs_cm["data"].items():
                (docs_dir / key).write_text(content, encoding="utf-8")
            for key, b64 in (docs_cm.get("binaryData") or {}).items():
                (docs_dir / key).write_bytes(base64.b64decode(b64))

            # 1. Run render-cloud-console.py from flat /app + /app-docs without PyYAML or cryptography
            render_code = f"""
import os, sys
os.environ['SWIRL_CONSOLE_ASSETS_DIR'] = {str(docs_dir)!r}
sys.modules['yaml'] = None
sys.modules['cryptography'] = None
sys.path.insert(0, {str(app_dir / 'libs.zip')!r})
sys.path.insert(0, {str(app_dir)!r})
import importlib.util
spec = importlib.util.spec_from_file_location('rc', {str(app_dir / 'render-cloud-console.py')!r})
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
res = m.render_console_bundle({str(console_dir)!r}, brand_name='Example Cloud', lang='fr')
assert res['files'] == ['index.html', 'console.css', 'console.js']
"""
            p1 = subprocess.run([sys.executable, "-c", render_code], capture_output=True, text=True, check=False)
            self.assertEqual(p1.returncode, 0, msg=p1.stderr + p1.stdout)

            # 2. Import cloud-api.py from flat /app + /app-docs without PyYAML or cryptography and verify price-promise + sizes
            api_code = f"""
import sys
sys.modules['yaml'] = None
sys.modules['cryptography'] = None
sys.path.insert(0, {str(docs_dir / 'docs-libs.zip')!r})
sys.path.insert(0, {str(docs_dir)!r})
sys.path.insert(0, {str(app_dir / 'libs.zip')!r})
sys.path.insert(0, {str(app_dir)!r})
import importlib.util
spec = importlib.util.spec_from_file_location('ca', {str(app_dir / 'cloud-api.py')!r})
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
sizes = m.cloud_sizes.list_sizes(path={str(app_dir / 'cloud-sizes.json')!r})
assert 'vm' in sizes and len(sizes['vm']) >= 1
hist = m.cloud_billing.load_and_validate_price_history(
    history_path={str(app_dir / 'price-history.json')!r},
    catalog_path={str(app_dir / 'cloud-sizes.json')!r},
)
assert hist['schemaVersion'] == 1
import auditor_room
assert 'docs-libs.pkg.xz/' in auditor_room.__file__, auditor_room.__file__
import eu_baremetal
assert 'docs-libs.pkg.xz/' in eu_baremetal.__file__, eu_baremetal.__file__
"""
            p2 = subprocess.run([sys.executable, "-c", api_code], capture_output=True, text=True, check=False)
            self.assertEqual(p2.returncode, 0, msg=p2.stderr + p2.stdout)

            # 3. CLI --output emits valid JSON ConfigMap
            out_file = Path(tmp) / "cm.json"
            p3 = subprocess.run(
                [sys.executable, str(SCRIPT), "--output", str(out_file)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p3.returncode, 0, msg=p3.stderr)
            parsed = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(parsed["metadata"]["name"], "cloud-control-plane-bundle")

            # 4. --apply --restart invokes kubectl apply (twice) + rollout restart + rollout status
            from unittest import mock
            calls = []
            def fake_run(cmd, **kwargs):
                calls.append(cmd)
                return mock.Mock(returncode=0, stdout="ok\n", stderr="")
            with mock.patch.object(MOD.subprocess, "run", side_effect=fake_run):
                rc = MOD.main(["--apply", "--restart", "--namespace", "infra"])
            self.assertEqual(rc, 0)
            self.assertEqual(len(calls), 4)
            self.assertIn("apply", calls[0])
            self.assertIn("apply", calls[1])
            self.assertEqual(calls[2][-3:], ["rollout", "restart", "deployment/cloud-control-plane"])
            self.assertEqual(calls[3][-4:-1], ["rollout", "status", "deployment/cloud-control-plane"])


if __name__ == "__main__":
    unittest.main()
