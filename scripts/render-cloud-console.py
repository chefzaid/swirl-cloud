#!/usr/bin/env python3
"""Zero-CDN, CSP-strict Swirl Cloud Web Console generator (TODO §54, §56, §61, §67).

Emits a self-contained static console bundle (index.html, console.css, console.js)
driven exclusively by the live /v1 HTTP API with zero external CDNs, zero trackers,
Swirl Obsidian Plum & Walkman Orange design system (white-labelable via --primary-color),
English-only UI with an extensible I18N/registerLocale() engine, automatic Keycloak
ForwardAuth session detection (/v1/me), collapsible sidebar navigation, searchable
Org/Project pickers, Cmd/Ctrl+K command palette, slide-over resource detail drawer
(YAML / OpenTofu HCL / CLI parity, lifecycle, VM rebuild, PG PITR), contextual guide,
and DOM-XSS-safe rendering (zero innerHTML).
"""

from __future__ import annotations

import argparse
import gzip
import html
import json
import lzma
import os
import pathlib
import re

HEX_RE = re.compile(r"^#[0-9a-fA-F]{6}\Z")
DEFAULT_PRIMARY_COLOR = "#6a33a6"


def _read_candidate_asset(candidate: pathlib.Path, filename: str) -> str | None:
    if filename == "console.js":
        src_dir = candidate.parent / "src"
        parts = sorted(src_dir.glob("*.js")) if src_dir.is_dir() else []
        if parts:
            return "".join(p.read_text(encoding="utf-8") for p in parts)
    if candidate.is_file():
        return candidate.read_text(encoding="utf-8")
    gz_candidate = candidate.with_name(candidate.name + ".gz")
    if gz_candidate.is_file():
        return gzip.decompress(gz_candidate.read_bytes()).decode("utf-8")
    xz_candidate = candidate.with_name(candidate.name + ".xz")
    if xz_candidate.is_file():
        return lzma.decompress(xz_candidate.read_bytes()).decode("utf-8")
    return None


def _load_asset(filename: str) -> str:
    if not filename or "/" in filename or "\\" in filename or ".." in filename:
        raise ValueError(f"Invalid console asset filename {filename!r}")
    here = pathlib.Path(__file__).resolve().parent
    env_dir = os.environ.get("SWIRL_CONSOLE_ASSETS_DIR")
    candidates = [
        here / filename,
        here / "lib" / "console" / filename,
        here.parent / "app-docs" / filename,
        pathlib.Path("/app-docs") / filename,
    ]
    if env_dir:
        candidates.insert(0, pathlib.Path(env_dir) / filename)
    for candidate in candidates:
        loaded = _read_candidate_asset(candidate, filename)
        if loaded is not None:
            return loaded
    raise FileNotFoundError(f"Console asset {filename!r} not found beside {here}")


def _build_console_index_html(
    *,
    brand_name: str,
    raw_api: str,
    default_org: str,
    default_project: str,
) -> str:
    safe_brand = html.escape(brand_name)
    safe_initial = html.escape((brand_name.strip()[:1] or "S").upper())
    safe_api = html.escape(raw_api.rstrip("/"))
    safe_org = html.escape(default_org)
    safe_proj = html.escape(default_project)
    return (
        '<!doctype html>\n'
        f'<html lang="en" data-theme="dark" data-api-base="{safe_api}" data-default-org="{safe_org}" data-default-project="{safe_proj}">\n'
        '<head>\n'
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width,initial-scale=1">\n'
        '  <meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\'; style-src \'self\'; connect-src \'self\' http://127.0.0.1:* http://localhost:*; object-src \'none\'; base-uri \'none\'">\n'
        f'  <title>{safe_brand} Console</title>\n'
        '  <link rel="stylesheet" href="/console/console.css">\n'
        '</head>\n'
        '<body>\n'
        '  <div id="app-shell" class="app-shell">\n'
        '    <aside class="sidebar" aria-label="Primary navigation">\n'
        '      <div class="sidebar-brand">\n'
        '        <div class="brand-mark">\n'
        f'          <div class="brand-logo" aria-hidden="true">{safe_initial}</div>\n'
        '          <div class="brand-text">\n'
        f'            <div class="brand-title">{safe_brand}<span class="brand-dot">.</span></div>\n'
        '            <div id="brand-sub" class="brand-sub">Sovereign Cloud Console</div>\n'
        '          </div>\n'
        '        </div>\n'
        '        <button id="sidebar-toggle" class="btn btn-ghost btn-icon" type="button" title="Toggle sidebar" aria-label="Toggle sidebar">&#9776;</button>\n'
        '      </div>\n'
        '      <nav id="sidebar-nav" class="sidebar-nav"></nav>\n'
        '      <div class="sidebar-footer">\n'
        '        <span class="sidebar-footer-text mono">API /v1.1 · Zero-CDN</span>\n'
        '      </div>\n'
        '    </aside>\n'
        '    <div class="main-col">\n'
        '      <header class="topbar">\n'
        '        <div class="topbar-left">\n'
        '          <div class="scope-picker" aria-label="Organization and project scope">\n'
        '            <select id="org-select" class="scope-select" aria-label="Organization"></select>\n'
        '            <span class="scope-sep">/</span>\n'
        '            <select id="project-select" class="scope-select" aria-label="Project"></select>\n'
        '            <button id="btn-new-proj" class="btn btn-sm" type="button">+ Project</button>\n'
        '          </div>\n'
        '          <button id="cmd-trigger" class="cmd-trigger" type="button">\n'
        '            <span id="cmd-trigger-label">Quick actions</span>\n'
        '            <kbd>Ctrl K</kbd>\n'
        '          </button>\n'
        '        </div>\n'
        '        <div class="topbar-right">\n'
        '          <button id="mode-pill" class="mode-pill sandbox" type="button" title="Operating mode"></button>\n'
        '          <span id="session-badge" class="mono" style="color:var(--muted)"></span>\n'
        '          <button id="theme-toggle" class="btn btn-sm" type="button">Light</button>\n'
        '          <button id="help-toggle" class="help-btn" type="button" title="Contextual Guide" aria-label="Contextual Guide">?</button>\n'
        '        </div>\n'
        '      </header>\n'
        '      <div id="mode-banner" class="mode-banner hidden" role="status"></div>\n'
        '      <main id="content" class="content"></main>\n'
        '    </div>\n'
        '  </div>\n'
        '  <div id="drawer-root"></div>\n'
        '  <div id="modal-root"></div>\n'
        '  <div id="toast-stack" class="toast-stack" aria-live="polite"></div>\n'
        '  <script src="/console/console.js"></script>\n'
        '</body>\n'
        '</html>\n'
    )


def _validate_console_bundle_inputs(primary_color: str, lang: str, api_base: str) -> str:
    if not isinstance(primary_color, str) or not HEX_RE.fullmatch(primary_color):
        raise ValueError(f"primary_color must be #RRGGBB, got {primary_color!r}")
    if lang not in ("en", "fr", "de"):
        raise ValueError(f"lang must be 'en', 'fr', or 'de', got {lang!r}")
    raw_api = str(api_base or "").strip()
    if (
        not raw_api
        or raw_api.startswith("//")
        or any(ch.isspace() or ord(ch) < 32 for ch in raw_api)
        or not raw_api.startswith(("/", "http://", "https://"))
    ):
        raise ValueError(f"api_base must be a relative path or http(s):// URL, got {api_base!r}")
    return raw_api


def render_console_bundle(
    output_dir: str | pathlib.Path,
    *,
    brand_name: str = "Swirl Cloud",
    primary_color: str = DEFAULT_PRIMARY_COLOR,
    api_base: str = "/v1",
    default_org: str = "demo",
    default_project: str = "sandbox",
    lang: str = "en",
) -> dict:
    raw_api = _validate_console_bundle_inputs(primary_color, lang, api_base)
    out = pathlib.Path(output_dir)
    if out.is_symlink():
        raise ValueError(f"Refusing to render console bundle through symlinked directory: {out}")
    out.mkdir(parents=True, exist_ok=True)

    css = _load_asset("console.css").replace("__PRIMARY_COLOR__", primary_color)
    js = _load_asset("console.js")
    index_html = _build_console_index_html(
        brand_name=brand_name, raw_api=raw_api, default_org=default_org, default_project=default_project,
    )

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    for fname, payload in (("index.html", index_html), ("console.css", css), ("console.js", js)):
        target = out / fname
        if target.is_symlink():
            raise ValueError(f"Refusing to overwrite symlinked console asset: {target}")
        with os.fdopen(os.open(target, flags, 0o644), "w", encoding="utf-8") as handle:
            handle.write(payload)
    return {
        "outputDir": str(out),
        "brandName": brand_name,
        "apiBase": api_base,
        "lang": "en",
        "files": ["index.html", "console.css", "console.js"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="Output directory for static console bundle")
    parser.add_argument("--brand-name", default="Swirl Cloud")
    parser.add_argument("--primary-color", default=DEFAULT_PRIMARY_COLOR)
    parser.add_argument("--api-base", default="/v1")
    parser.add_argument("--default-org", default="demo")
    parser.add_argument("--default-project", default="sandbox")
    parser.add_argument("--lang", choices=("en", "fr", "de"), default="en")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    res = render_console_bundle(
        args.output,
        brand_name=args.brand_name,
        primary_color=args.primary_color,
        api_base=args.api_base,
        default_org=args.default_org,
        default_project=args.default_project,
        lang=args.lang,
    )
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        print(f"Rendered {res['brandName']} console to {res['outputDir']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
