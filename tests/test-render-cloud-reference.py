#!/usr/bin/env python3
"""Tests for OpenAPI + size-catalogue help-center reference generator."""

import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/render-cloud-reference.py"
SPEC = importlib.util.spec_from_file_location("render_cloud_reference", SCRIPT)
MOD = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MOD)


class RenderCloudReferenceTest(unittest.TestCase):
    def test_generates_complete_markdown_with_mermaid_sizes_runtimes_slas_and_openapi(self):
        md = MOD.render_reference_markdown(ROOT)
        self.assertIn("# Swirl Cloud Reference", md)
        self.assertIn("```mermaid", md)
        self.assertIn("vm-standard-2", md)
        self.assertIn("vol-replicated-20", md)
        self.assertIn("Zero-Dockerfile runtime support table", md)
        self.assertIn("round-the-clock-24x7", md)
        self.assertIn("/v1/openapi.json", md)
        self.assertIn("/v1/regions", md)

    def test_cli_writes_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "reference.md"
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--output", str(out)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr + proc.stdout)
            text = out.read_text(encoding="utf-8")
            self.assertIn("## REST API reference", text)


if __name__ == "__main__":
    unittest.main()
