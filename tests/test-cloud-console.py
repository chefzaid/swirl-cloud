#!/usr/bin/env python3
"""Tests for zero-CDN, CSP-strict Swirl Cloud static Web Console generator (TODO §54, §56, §61)."""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/render-cloud-console.py"


class CloudConsoleTests(unittest.TestCase):
    def test_console_bundle_csp_escaping_zero_cdn_and_js_syntax(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp) / "console"
            r = subprocess.run(
                [
                    sys.executable, str(SCRIPT),
                    "--output", str(out),
                    "--brand-name", "Nordic <EU> Cloud",
                    "--primary-color", "#1B4332",
                    "--json",
                ],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(r.returncode, 0, r.stderr)
            meta = json.loads(r.stdout)
            self.assertEqual(meta["files"], ["index.html", "console.css", "console.js"])

            html_txt = (out / "index.html").read_text(encoding="utf-8")
            js_txt = (out / "console.js").read_text(encoding="utf-8")
            css_txt = (out / "console.css").read_text(encoding="utf-8")

            # HTML-escaped brand, strict CSP, zero external CDNs, zero innerHTML
            self.assertIn("Nordic &lt;EU&gt; Cloud", html_txt)
            self.assertIn("Content-Security-Policy", html_txt)
            self.assertIn('id="sidebar-nav"', html_txt)
            self.assertIn('id="org-select"', html_txt)
            self.assertIn('id="cmd-trigger"', html_txt)
            self.assertNotIn("https://", html_txt)
            self.assertNotIn("http://cdn", html_txt.lower())
            self.assertNotIn("innerHTML", js_txt)
            self.assertIn("events?role=agent", js_txt)
            css_txt = (out / "console.css").read_text(encoding="utf-8")
            for required_cls in (".tabs", ".tab-btn", ".callout.info", ".err-callout", ".row-actions"):
                self.assertIn(required_cls, css_txt)
            self.assertIn("/transparency-log", js_txt)
            self.assertIn("/price-promise", js_txt)
            self.assertIn("registerLocale", js_txt)
            self.assertIn("/directory", js_txt)
            self.assertIn("/catalog/addons", js_txt)
            self.assertIn("/catalog/ai-models", js_txt)
            self.assertIn("/compliance/controls", js_txt)
            self.assertIn("/apps/preview-contract", js_txt)
            self.assertIn("/firewalls/compile", js_txt)
            self.assertIn("/vpn/compile", js_txt)
            self.assertIn("/buckets/keys", js_txt)
            self.assertIn("/finops/bill-quote", js_txt)
            self.assertIn("/migrations/vmware/plan", js_txt)
            self.assertIn("/data-act/exit", js_txt)
            self.assertIn("/support-access", js_txt)
            self.assertIn("/auditor-room", js_txt)
            self.assertIn("/webhooks", js_txt)
            self.assertIn("/me/ssh-keys", js_txt)
            self.assertIn("/workspaces/compile", js_txt)
            self.assertIn("/edge-rules/compile", js_txt)
            self.assertIn("/partner/branding/compile", js_txt)
            self.assertIn("/observability/cluster", js_txt)
            self.assertIn("/ai/gateway/simulate", js_txt)
            self.assertIn("/ai/training/compile", js_txt)
            self.assertIn("/ai/rag/simulate", js_txt)
            self.assertIn("/buckets/worm", js_txt)
            self.assertIn("/compliance/oscal", js_txt)
            self.assertIn("/compliance/connector", js_txt)
            self.assertIn("/apps/import", js_txt)
            self.assertIn("/runners/parse-label", js_txt)
            self.assertIn("/me/ssh-ca/validate", js_txt)
            self.assertIn("/jml/plan", js_txt)
            self.assertIn("/kubeconfig", js_txt)
            self.assertIn("/buckets/presign", js_txt)
            self.assertIn("/alerts/compile", js_txt)
            self.assertIn("/catalog/marketplace-apps", js_txt)
            self.assertIn("/marketplace/install-plan", js_txt)
            self.assertIn("/volumes/shared-rwx", js_txt)
            self.assertIn("/deployments/plan-waves", js_txt)
            self.assertIn("/previews", js_txt)
            self.assertIn("console-session", js_txt)
            self.assertIn("EventSource", js_txt)
            self.assertIn("createElementNS", js_txt)
            self.assertIn('href="/console/console.css"', html_txt)
            self.assertIn('src="/console/console.js"', html_txt)
            self.assertIn("#1B4332", css_txt)
            self.assertIn("#e8650f", css_txt)

            # Verify every t("...") key and navigate("...") target in console.js is defined
            import re
            en_block = re.search(r"en:\s*\{(.*?)\n  \},", js_txt, re.S)
            self.assertIsNotNone(en_block, "Could not locate I18N.en block")
            defined_keys = set(re.findall(r"^\s+([a-zA-Z0-9_]+):", en_block.group(1), re.M))
            used_keys = set(re.findall(r'\bt\("([a-zA-Z0-9_]+)"\)', js_txt))
            missing_keys = sorted(used_keys - defined_keys)
            self.assertEqual([], missing_keys, f"Undefined I18N.en keys referenced by t(): {missing_keys}")

            views_block = re.search(r"const views = \{(.*?)\n  \};", js_txt, re.S)
            self.assertIsNotNone(views_block, "Could not locate views map in renderView()")
            defined_views = set(re.findall(r'^\s+"?([a-z0-9-]+)"?:', views_block.group(1), re.M))
            used_views = set(re.findall(r'navigate\("([a-z0-9-]+)"\)', js_txt))
            missing_views = sorted(used_views - defined_views)
            self.assertEqual([], missing_views, f"Undefined navigate() routes: {missing_views}")

            # Verify core runtime helper functions exist (prevents ReferenceError regressions)
            for fn in ("downloadBlob", "downloadFile", "formatDate", "openConfirmModal", "navIconSvg", "svgEl", "renderCodeBox"):
                self.assertRegex(js_txt, rf"(?:async\s+)?function\s+{fn}\s*\(", f"Missing helper function {fn}()")

            # Verify valid JS syntax with node --check if node is installed
            node = shutil.which("node")
            if node:
                chk = subprocess.run([node, "--check", str(out / "console.js")], capture_output=True, text=True)
                self.assertEqual(chk.returncode, 0, chk.stderr)


if __name__ == "__main__":
    unittest.main()
