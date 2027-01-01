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

            views_block = re.search(r"const (?:views|_VIEW_RENDERERS) = \{(.*?)\n\s*\};", js_txt, re.S)
            self.assertIsNotNone(views_block, "Could not locate views map in 80-boot.js")
            defined_views = set(re.findall(r'^\s+"?([a-z0-9-]+)"?:', views_block.group(1), re.M))
            used_views = set(re.findall(r'navigate\("([a-z0-9-]+)"\)', js_txt))
            missing_views = sorted(used_views - defined_views)
            self.assertEqual([], missing_views, f"Undefined navigate() routes: {missing_views}")

            # Verify every static CSS class used in console.js is defined in console.css
            defined_css = set(re.findall(r"\.([a-zA-Z_-][a-zA-Z0-9_-]*)", css_txt))
            used_css: set[str] = set()
            for pat in (r'\bclass\s*:\s*["\']([^"\']+)["\']', r'\bclassName\s*=\s*["\']([^"\']+)["\']'):
                for grp in re.findall(pat, js_txt):
                    for tok in grp.split():
                        if re.match(r"^[a-zA-Z_-][a-zA-Z0-9_-]*$", tok):
                            used_css.add(tok)
            missing_css = sorted(used_css - defined_css)
            self.assertEqual([], missing_css, f"CSS classes used in console.js but undefined in console.css: {missing_css}")

            # Verify core runtime helper functions exist (prevents ReferenceError regressions)
            for fn in ("downloadBlob", "downloadFile", "formatDate", "openConfirmModal", "navIconSvg", "svgEl", "renderCodeBox", "kpiCard"):
                self.assertRegex(js_txt, rf"(?:async\s+)?function\s+{fn}\s*\(", f"Missing helper function {fn}()")

            # Static JS lexer check: every bare top-level function call in console.js must be declared or a JS/DOM builtin
            out_chars: list[str] = []
            i, n = 0, len(js_txt)
            tpl_stack: list[int] = []
            prev_tok = ""
            prev_word = ""
            regex_kw = {"return", "case", "typeof", "void", "delete", "throw", "in", "of", "else", "yield", "await"}
            while i < n:
                ch = js_txt[i]
                nxt = js_txt[i + 1] if i + 1 < n else ""
                if ch == "/" and nxt == "/":
                    i = js_txt.find("\n", i)
                    if i == -1:
                        break
                    out_chars.append("\n")
                elif ch == "/" and nxt == "*":
                    end = js_txt.find("*/", i + 2)
                    i = n if end == -1 else end + 2
                    out_chars.append(" ")
                elif ch == "/" and (prev_tok in ("", "(", "[", "{", ",", ";", ":", "=", "!", "&", "|", "?", "+", "-", "*", "%", "^", "~", "<", ">", "\n") or prev_word in regex_kw):
                    i += 1
                    in_cls = False
                    while i < n:
                        if js_txt[i] == "\\":
                            i += 2
                        elif js_txt[i] == "[":
                            in_cls = True
                            i += 1
                        elif js_txt[i] == "]":
                            in_cls = False
                            i += 1
                        elif js_txt[i] == "/" and not in_cls:
                            i += 1
                            break
                        elif js_txt[i] == "\n":
                            break
                        else:
                            i += 1
                    while i < n and js_txt[i].isalpha():
                        i += 1
                    out_chars.append("/re/")
                    prev_tok, prev_word = "r", ""
                elif ch in ('"', "'"):
                    q = ch
                    i += 1
                    while i < n:
                        if js_txt[i] == "\\":
                            i += 2
                        elif js_txt[i] == q:
                            i += 1
                            break
                        else:
                            i += 1
                    out_chars.append('""')
                    prev_tok, prev_word = "s", ""
                elif ch == "`":
                    i += 1
                    out_chars.append('""')
                    while i < n:
                        if js_txt[i] == "\\":
                            i += 2
                        elif js_txt[i] == "`":
                            i += 1
                            break
                        elif js_txt[i] == "$" and i + 1 < n and js_txt[i + 1] == "{":
                            out_chars.append(" ; ")
                            tpl_stack.append(1)
                            i += 2
                            prev_tok, prev_word = ";", ""
                            break
                        else:
                            i += 1
                    else:
                        prev_tok, prev_word = "s", ""
                elif ch == "{" and tpl_stack:
                    tpl_stack[-1] += 1
                    out_chars.append(ch)
                    i += 1
                    prev_tok, prev_word = "{", ""
                elif ch == "}" and tpl_stack:
                    tpl_stack[-1] -= 1
                    if tpl_stack[-1] == 0:
                        tpl_stack.pop()
                        out_chars.append(" ; ")
                        i += 1
                        while i < n:
                            if js_txt[i] == "\\":
                                i += 2
                            elif js_txt[i] == "`":
                                i += 1
                                break
                            elif js_txt[i] == "$" and i + 1 < n and js_txt[i + 1] == "{":
                                out_chars.append(" ; ")
                                tpl_stack.append(1)
                                i += 2
                                prev_tok, prev_word = ";", ""
                                break
                            else:
                                i += 1
                        prev_tok, prev_word = "s", ""
                    else:
                        out_chars.append(ch)
                        i += 1
                        prev_tok, prev_word = "}", ""
                elif ch.isalpha() or ch in ("_", "$"):
                    j = i
                    while j < n and (js_txt[j].isalnum() or js_txt[j] in ("_", "$")):
                        j += 1
                    word = js_txt[i:j]
                    out_chars.append(word)
                    prev_tok, prev_word = "w", word
                    i = j
                else:
                    out_chars.append(ch)
                    if not ch.isspace():
                        prev_tok, prev_word = ch, ""
                    i += 1
            clean_js = "".join(out_chars)
            decls = set(re.findall(r"(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(", clean_js))
            decls |= set(re.findall(r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b", clean_js))
            for m in re.findall(r"\b(?:const|let|var)\s*[\[{]([^\]}]+)[\]}]", clean_js):
                decls |= set(re.findall(r"([A-Za-z_$][A-Za-z0-9_$]*)", m))
            for m in re.findall(r"function\s*[A-Za-z0-9_$]*\s*\(([^)]*)\)", clean_js):
                decls |= set(re.findall(r"([A-Za-z_$][A-Za-z0-9_$]*)", m))
            for m in re.findall(r"\(([^)]*)\)\s*=>", clean_js):
                decls |= set(re.findall(r"([A-Za-z_$][A-Za-z0-9_$]*)", m))
            decls |= set(re.findall(r"([A-Za-z_$][A-Za-z0-9_$]*)\s*=>", clean_js))
            js_builtins = {
                "if", "else", "for", "while", "switch", "catch", "return", "typeof", "void", "delete",
                "new", "await", "throw", "case", "in", "of", "yield",
                "Array", "Object", "String", "Number", "Boolean", "Date", "Math", "JSON", "Promise",
                "Set", "Map", "RegExp", "Error", "URL", "URLSearchParams", "Blob", "FileReader",
                "EventSource", "FormData", "Headers", "AbortController", "Uint8Array", "XMLSerializer",
                "fetch", "parseInt", "parseFloat", "isNaN", "isFinite", "encodeURIComponent",
                "decodeURIComponent", "setTimeout", "clearTimeout", "setInterval", "clearInterval",
                "requestAnimationFrame", "atob", "btoa", "alert", "confirm", "prompt",
                "console", "window", "document", "navigator", "location", "history",
                "localStorage", "sessionStorage", "performance",
            }
            bare_calls = set(re.findall(r"(?<![.\w$])([A-Za-z_$][A-Za-z0-9_$]*)\s*\(", clean_js))
            undef_calls = sorted(c for c in bare_calls if c not in decls and c not in js_builtins)
            self.assertEqual([], undef_calls, f"Undefined function calls detected in console.js: {undef_calls}")

            # Guard against multi-argument .appendChild(a, b) (silently drops b+) and .append() (unsupported in Node DOM shim)
            multi_append = []
            search_pos = 0
            while True:
                idx = clean_js.find(".appendChild(", search_pos)
                if idx == -1:
                    break
                p = idx + len(".appendChild(")
                depth, commas = 1, 0
                while p < len(clean_js) and depth > 0:
                    ch = clean_js[p]
                    if ch in "([{":
                        depth += 1
                    elif ch in ")]}":
                        depth -= 1
                    elif ch == "," and depth == 1:
                        commas += 1
                    p += 1
                if commas > 0:
                    multi_append.append(clean_js[idx:min(p, idx + 80)].replace("\n", " "))
                search_pos = idx + 1
            self.assertEqual([], multi_append, f"Multi-argument .appendChild() calls silently drop extra nodes: {multi_append}")
            self.assertNotIn(".append(", clean_js, "Use .appendChild() instead of .append() for Node DOM compatibility")

            # Verify every CSS custom property var(--...) used in console.css & console.js is defined in console.css
            defined_css_vars = set(re.findall(r"(--[a-z0-9-]+)\s*:", css_txt))
            used_css_vars = set(re.findall(r"var\(\s*(--[a-z0-9-]+)", css_txt + "\n" + js_txt))
            missing_css_vars = sorted(used_css_vars - defined_css_vars)
            self.assertEqual([], missing_css_vars, f"Undefined CSS custom properties: {missing_css_vars}")

            # Verify valid JS syntax with node --check if node is installed
            node = shutil.which("node")
            if node:
                chk = subprocess.run([node, "--check", str(out / "console.js")], capture_output=True, text=True)
                self.assertEqual(chk.returncode, 0, chk.stderr)
                # Exercise spreadsheetSafeCell() directly to verify CSV formula neutralization
                fn_match = re.search(r"(function spreadsheetSafeCell\(v\)\s*\{.*?\n\})", js_txt, re.S)
                self.assertIsNotNone(fn_match, "Missing spreadsheetSafeCell() in console.js")
                csv_test = (
                    fn_match.group(1) + "\n"
                    "const assert = require('assert');\n"
                    "assert.strictEqual(spreadsheetSafeCell('=CMD()'), \"'=CMD()\");\n"
                    "assert.strictEqual(spreadsheetSafeCell('+1+1'), \"'+1+1\");\n"
                    "assert.strictEqual(spreadsheetSafeCell('@SUM(A1)'), \"'@SUM(A1)\");\n"
                    "assert.strictEqual(spreadsheetSafeCell('  =HYPERLINK()'), \"'  =HYPERLINK()\");\n"
                    "assert.strictEqual(spreadsheetSafeCell(-12.5), '-12.5');\n"
                    "assert.strictEqual(spreadsheetSafeCell('normal'), 'normal');\n"
                )
                csv_chk = subprocess.run([node, "-e", csv_test], capture_output=True, text=True)
                self.assertEqual(csv_chk.returncode, 0, csv_chk.stderr)
            self.assertIn("function safeUrlAttr(", js_txt)

            # Protocol-relative api_base must be refused
            bad_r = subprocess.run(
                [sys.executable, str(SCRIPT), "--output", str(out), "--api-base", "//evil.example/v1"],
                text=True, capture_output=True, check=False,
            )
            self.assertNotEqual(bad_r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
