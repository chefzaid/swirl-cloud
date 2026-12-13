#!/usr/bin/env python3
"""Tests for ConfigMap cloud-control-plane-bundle packaging and stdlib-only container boot."""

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
        self.assertIn("addon-catalogue.json", cm["data"])
        self.assertIn("ai-models.json", cm["data"])
        self.assertIn("runtime-support.json", cm["data"])
        self.assertIn("compliance-controls.json", cm["data"])
        self.assertIn("help-docs.json", cm["data"])

        # Guard Kubernetes 1 MiB ConfigMap ceiling (keep comfortable headroom under 950 KiB)
        total_bytes = len(json.dumps(cm, separators=(",", ":")).encode("utf-8"))
        self.assertLess(total_bytes, 950_000, f"ConfigMap bundle too close to 1 MiB ceiling: {total_bytes} bytes")

        # Every ConfigMap key must be a valid flat Kubernetes key (no slashes)
        for key in cm["data"]:
            self.assertNotIn("/", key)

        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / "app"
            console_dir = Path(tmp) / "console"
            app_dir.mkdir()
            for key, content in cm["data"].items():
                (app_dir / key).write_text(content, encoding="utf-8")

            # 1. Run render-cloud-console.py from flat /app without PyYAML or cryptography
            render_code = f"""
import sys
sys.modules['yaml'] = None
sys.modules['cryptography'] = None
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

            # 2. Import cloud-api.py from flat /app without PyYAML or cryptography and verify price-promise + sizes
            api_code = f"""
import sys
sys.modules['yaml'] = None
sys.modules['cryptography'] = None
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


if __name__ == "__main__":
    unittest.main()
