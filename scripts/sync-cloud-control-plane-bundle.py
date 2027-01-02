#!/usr/bin/env python3
"""Package the Swirl Cloud Control Plane + Web Console runtime into ConfigMap cloud-control-plane-bundle.

Converts YAML catalogues (`cloud-sizes.yaml`, `price-history.yaml`, `vm-images.yaml`)
into JSON so the in-cluster `python:3.14-alpine` pod runs 100% on the Python standard
library with zero external pip installs or PyYAML requirements.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import importlib.util
import io
import json
import lzma
from pathlib import Path
import subprocess
import sys
import zipfile

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts/lib") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts/lib"))
from cloud_validation import safe_write_text as _cv_safe_write_text, sha256_canonical_json  # noqa: E402

BUNDLE_SCRIPTS = (
    "scripts/cloud-api.py",
    "scripts/cosi-garage-driver.py",
    "scripts/render-cloud-console.py",
    "scripts/lib/api_gateway_service.py",
    "scripts/lib/app_deployment_order.py",
    "scripts/lib/app_edge_rules.py",
    "scripts/lib/app_exec_broker.py",
    "scripts/lib/app_jobs_compiler.py",
    "scripts/lib/cloud_billing.py",
    "scripts/lib/cloud_buckets.py",
    "scripts/lib/cloud_console_session.py",
    "scripts/lib/cloud_control_plane.py",
    "scripts/lib/cloud_dev_workspace.py",
    "scripts/lib/cloud_firewall.py",
    "scripts/lib/cloud_images.py",
    "scripts/lib/cloud_k8s_clusters.py",
    "scripts/lib/cloud_oidc.py",
    "scripts/lib/cloud_pg_schema.py",
    "scripts/lib/cloud_placement.py",
    "scripts/lib/cloud_rate_card.py",
    "scripts/lib/cloud_regions.py",
    "scripts/lib/cloud_runner_cache.py",
    "scripts/lib/cloud_sizes.py",
    "scripts/lib/cloud_status_sync.py",
    "scripts/lib/cloud_tofu.py",
    "scripts/lib/cloud_validation.py",
    "scripts/lib/cloud_vpn.py",
    "scripts/lib/console_governance.py",
    "scripts/lib/cozystack_driver.py",
    "scripts/lib/deployment_webhooks.py",
    "scripts/lib/live_gitlab_ops.py",
    "scripts/lib/live_k8s_ops.py",
    "scripts/lib/live_keycloak_ops.py",
    "scripts/lib/live_vault_ops.py",
    "scripts/lib/office_hours.py",
    "scripts/lib/shared_volumes.py",
    "scripts/lib/team_config_store.py",
    "scripts/lib/tenant_observability.py",
)

BUNDLE_PACKAGES = (
    "scripts/lib/cloud_cp",
    "scripts/lib/live_k8s",
)

# Secondary compiler/export Python modules packaged into cloud-control-plane-docs
# and imported via PYTHONPATH=/app:/app-docs so both ConfigMaps keep ample headroom.
DOCS_PYTHON_LIBS = (
    "scripts/cloud-bill-quote.py",
    "scripts/cloud-runner-broker.py",
    "scripts/import-vmware.py",
    "scripts/lib/ai_gateway_policy.py",
    "scripts/lib/ai_model_catalogue.py",
    "scripts/lib/ai_training_queue.py",
    "scripts/lib/auditor_room.py",
    "scripts/lib/cloud_capacity_orders.py",
    "scripts/lib/cloud_demo.py",
    "scripts/lib/cloud_hyok.py",
    "scripts/lib/cloud_pg_adapter.py",
    "scripts/lib/cloud_sleep.py",
    "scripts/lib/cloud_ai_gateway.py",
    "scripts/lib/cloud_catalog_packages.py",
    "scripts/lib/cloud_imds.py",
    "scripts/lib/cloud_rag.py",
    "scripts/lib/cloud_runner_broker.py",
    "scripts/lib/cloud_fleet.py",
    "scripts/lib/data_act_exit.py",
    "scripts/lib/env_clone.py",
    "scripts/lib/eu_baremetal.py",
    "scripts/lib/eu_baremetal_adapters.py",
    "scripts/lib/eu_baremetal_catalog.py",
    "scripts/lib/jml_lifecycle.py",
    "scripts/lib/live_webhook_worker.py",
    "scripts/lib/operator_transparency_log.py",
    "scripts/lib/oscal.py",
    "scripts/lib/partner_branding.py",
    "scripts/lib/project_drains.py",
    "scripts/lib/rag_acl_index.py",
    "scripts/lib/ransomware_backup_policy.py",
    "scripts/lib/ssh_ca_broker.py",
    "scripts/lib/support_access_broker.py",
)

DOCS_STATIC_FILES = (
    "scripts/lib/console/console.css",
    "scripts/lib/console/src",
    "config/cloudflare-origin-ca.pem",
)

YAML_TO_JSON_CONFIGS = (
    ("config/cloud-sizes.yaml", "cloud-sizes.json"),
    ("config/price-history.yaml", "price-history.json"),
    ("config/vm-images.yaml", "vm-images.json"),
)

DOCS_YAML_TO_JSON_CONFIGS = (
    ("config/addon-catalogue.yaml", "addon-catalogue.json"),
    ("config/ai-models.yaml", "ai-models.json"),
    ("config/eu-baremetal-providers.yaml", "eu-baremetal-providers.json"),
    ("config/runtime-support.yaml", "runtime-support.json"),
    ("k8s/files/compliance-controls.yaml", "compliance-controls.json"),
)


def _format_size_specs(row: dict) -> str:
    specs = []
    if row.get("vcpu"):
        specs.append(f"{row['vcpu']} vCPU")
    if row.get("memoryMiB"):
        specs.append(f"{round(row['memoryMiB'] / 1024, 1)} GiB RAM")
    if row.get("storageGiB"):
        specs.append(f"{row['storageGiB']} GiB storage")
    if row.get("sizeGiB"):
        specs.append(f"{row['sizeGiB']} GiB")
    if row.get("quotaGiB"):
        specs.append(f"{row['quotaGiB']} GiB quota")
    return ", ".join(specs) or "standard"


def _render_runtime_reference_lines(rt_path: Path) -> list[str]:
    if not rt_path.is_file():
        return []
    rt_doc = yaml.safe_load(rt_path.read_text(encoding="utf-8")) or {}
    lines = ["## Supported PaaS Runtimes & EOL Policy", ""]
    for rname, rmeta in (rt_doc.get("runtimes") or {}).items():
        raw_vers = rmeta.get("versions") or {}
        if isinstance(raw_vers, dict):
            vers = ", ".join(f"`{vk}` (EOL {vv.get('eol', '?') if isinstance(vv, dict) else vv})" for vk, vv in raw_vers.items())
        else:
            vers = ", ".join(f"`{v.get('version', v)}`" if isinstance(v, dict) else f"`{v}`" for v in raw_vers)
        lines.append(f"- **{rmeta.get('displayName', rname)}**: {vers}")
    lines.append("")
    return lines


def _build_cloud_reference_article(root: Path) -> dict:
    ref_lines = [
        "This reference page is compiled directly from this installation's declarative catalogues (`config/cloud-sizes.yaml`, `config/runtime-support.yaml`, `config/addon-catalogue.yaml`, `config/ai-models.yaml`) with zero external dependencies.",
        "",
        "## Fixed-EUR Cloud Sizes",
        "",
    ]
    sizes_path = root / "config/cloud-sizes.yaml"
    if sizes_path.is_file():
        sz_doc = yaml.safe_load(sizes_path.read_text(encoding="utf-8")) or {}
        for cat, rows in (sz_doc.get("catalog") or {}).items():
            ref_lines.append(f"### {cat.upper()}")
            for r in rows:
                ref_lines.append(f"- `{r['name']}` — **{r.get('monthlyEur', 0)} EUR/mo** ({_format_size_specs(r)})")
            ref_lines.append("")
    ref_lines.extend(_render_runtime_reference_lines(root / "config/runtime-support.yaml"))
    return {
        "id": "reference/cloud-catalogue-api",
        "section": "reference",
        "slug": "cloud-catalogue-api",
        "title": "Cloud Sizes, Fixed EUR Pricing & Runtime Reference",
        "description": "Auto-generated reference of this installation's fixed-EUR cloud sizes and supported PaaS runtimes.",
        "order": 1,
        "updated": "auto-generated",
        "body": "\n".join(ref_lines).strip(),
    }


def compile_help_docs(root: Path = ROOT) -> dict:
    """Compile docs/help/sections.yaml and all docs/help/<section>/*.md pages into offline JSON."""
    help_root = root / "docs/help"
    sections_raw = yaml.safe_load((help_root / "sections.yaml").read_text(encoding="utf-8")) or []
    sections = []
    articles = []
    for sec in sections_raw:
        sec_id = sec["id"]
        sec_dir = help_root / sec_id
        sec_articles = []
        if sec_dir.is_dir():
            for md_path in sorted(sec_dir.glob("*.md")):
                raw = md_path.read_text(encoding="utf-8")
                meta = {}
                body = raw
                if raw.startswith("---\n"):
                    parts = raw.split("\n---\n", 1)
                    if len(parts) == 2:
                        meta = yaml.safe_load(parts[0][4:]) or {}
                        body = parts[1].strip()
                slug = md_path.stem
                sec_articles.append({
                    "id": f"{sec_id}/{slug}",
                    "section": sec_id,
                    "slug": slug,
                    "title": str(meta.get("title") or slug.replace("-", " ").title()),
                    "description": str(meta.get("description") or ""),
                    "order": int(meta.get("order") or 99),
                    "updated": str(meta.get("updated") or ""),
                    "body": body,
                })
        sec_articles.sort(key=lambda a: (a["order"], a["slug"]))
        sections.append({
            "id": sec_id,
            "title": str(sec.get("title") or sec_id),
            "description": str(sec.get("description") or ""),
            "count": len(sec_articles),
        })
        articles.extend(sec_articles)

    articles.append(_build_cloud_reference_article(root))
    for sec in sections:
        if sec["id"] == "reference":
            sec["count"] += 1
            break

    return {"schemaVersion": 1, "sections": sections, "articles": articles}


def compile_module_catalog(root: Path = ROOT) -> dict:
    """Compile the 36+ declarative platform modules from scripts/lib/module_catalog.py into JSON."""
    mod_path = root / "scripts/lib/module_catalog.py"
    spec = importlib.util.spec_from_file_location("_bundle_module_catalog", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_bundle_module_catalog"] = mod
    spec.loader.exec_module(mod)
    modules = []
    for slug, desc in sorted(mod.BUILTIN_MODULES.items()):
        modules.append({
            "slug": slug,
            "name": desc.name,
            "category": desc.category,
            "spdxLicence": desc.spdx_licence,
            "namespace": desc.namespace,
            "minRamMib": desc.min_ram_mib,
            "minCpuMillicores": desc.min_cpu_millicores,
            "storageGib": desc.storage_gib,
            "dependencies": list(desc.dependencies),
            "keycloakClient": desc.keycloak_client,
            "vaultSecretPath": desc.vault_secret_path,
            "networkPolicy": desc.network_policy,
            "backupIncluded": desc.backup_included,
            "restoreTestScript": desc.restore_test_script,
            "alertGroup": desc.alert_group,
            "osiApproved": desc.osi_approved,
            "managedSaasAllowed": desc.managed_saas_allowed,
            "helmTemplate": desc.helm_template,
            "valuesToggle": desc.values_toggle,
        })
    return {
        "schemaVersion": 1,
        "summary": mod.catalog_summary(),
        "modules": modules,
    }


def _make_configmap(
    data: dict[str, str],
    *,
    namespace: str,
    name: str,
    binary_data: dict[str, str] | None = None,
) -> dict:
    digest = sha256_canonical_json({"data": data, "binaryData": binary_data or {}})
    cm: dict = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": {
                "app": "cloud-control-plane",
                "app.kubernetes.io/part-of": "swirl-cloud",
            },
            "annotations": {
                "argocd.argoproj.io/sync-options": "ServerSideApply=true",
                "swirl-cloud.io/bundle-sha256": digest,
            },
        },
        "data": data,
    }
    if binary_data:
        cm["binaryData"] = binary_data
    return cm


# Pure-logic Python modules (zero __file__ disk lookups) packed into deterministic DEFLATE
# zipimport archives (libs.zip / docs-libs.zip) to keep both ConfigMaps far below Kubernetes's 1 MiB ceiling.
BUNDLE_ZIP_LIBS = frozenset({
    "api_gateway_service.py",
    "app_deployment_order.py",
    "app_edge_rules.py",
    "app_exec_broker.py",
    "app_jobs_compiler.py",
    "cloud_billing.py",
    "cloud_buckets.py",
    "cloud_console_session.py",
    "cloud_control_plane.py",
    "cloud_dev_workspace.py",
    "cloud_firewall.py",
    "cloud_k8s_clusters.py",
    "cloud_oidc.py",
    "cloud_pg_schema.py",
    "cloud_placement.py",
    "cloud_regions.py",
    "cloud_runner_cache.py",
    "cloud_status_sync.py",
    "cloud_tofu.py",
    "cloud_validation.py",
    "cloud_vpn.py",
    "console_governance.py",
    "cozystack_driver.py",
    "deployment_webhooks.py",
    "live_gitlab_ops.py",
    "live_k8s_ops.py",
    "live_keycloak_ops.py",
    "live_vault_ops.py",
    "office_hours.py",
    "team_config_store.py",
    "tenant_observability.py",
})


def _pack_deterministic_zip(entries: list[tuple[str, bytes]], *, compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compression, compresslevel=9 if compression == zipfile.ZIP_DEFLATED else None) as zf:
        for fname, raw in sorted(entries, key=lambda x: x[0]):
            zi = zipfile.ZipInfo(fname, date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = compression
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, raw)
    return buf.getvalue()


def _zip_launcher(zip_name: str, entry_name: str) -> str:
    return (
        "#!/usr/bin/env python3\n"
        f'"""Compressed ConfigMap launcher for {entry_name} (preserves __file__ and module globals)."""\n'
        "from pathlib import Path\n"
        "import zipfile\n\n"
        f'with zipfile.ZipFile(Path(__file__).resolve().parent / {zip_name!r}) as _zf:\n'
        f'    _SRC = _zf.read({entry_name!r}).decode("utf-8")\n'
        "del _zf\n"
        'exec(compile(_SRC, __file__, "exec"), globals())\n'
    )


def _pkg_xz_loader_module(xz_name: str, extra_xz_names: tuple[str, ...] = ("docs-libs.pkg.xz",)) -> str:
    return (
        '"""Stdlib-only in-memory MetaPathFinder for LZMA-packed Swirl Cloud packages & libs."""\n'
        "import importlib.abc\n"
        "import importlib.machinery\n"
        "import io\n"
        "import lzma\n"
        "from pathlib import Path\n"
        "import sys\n"
        "import zipfile\n\n"
        f"_XZ_NAME = {xz_name!r}\n"
        f"_EXTRA_XZ = {extra_xz_names!r}\n"
        "_PRIMARY_ZF = None\n"
        "_ARC_TO_ZF = {}\n"
        "_ARC_TO_BASE = {}\n\n"
        "def _locate_archive(name, base_dir=None, required=True):\n"
        "    candidates = []\n"
        "    if base_dir is not None:\n"
        "        candidates.append(Path(base_dir) / name)\n"
        "    p = Path(__file__).resolve()\n"
        "    for parent in p.parents:\n"
        "        candidates.append(parent / name)\n"
        "    for entry in sys.path:\n"
        "        if entry:\n"
        "            ep = Path(entry)\n"
        "            candidates.append((ep.parent if ep.is_file() or ep.name.endswith('.zip') else ep) / name)\n"
        "    candidates.append(Path('/app-docs') / name)\n"
        "    for cand in candidates:\n"
        "        if cand.is_file():\n"
        "            return cand\n"
        "    if required:\n"
        "        raise FileNotFoundError(f'Missing LZMA package archive {name}')\n"
        "    return None\n\n"
        "def _mount_archive(path):\n"
        "    raw = lzma.decompress(path.read_bytes())\n"
        "    zf = zipfile.ZipFile(io.BytesIO(raw))\n"
        "    for nm in zf.namelist():\n"
        "        _ARC_TO_ZF.setdefault(nm, zf)\n"
        "        _ARC_TO_BASE.setdefault(nm, path.parent)\n"
        "    return zf\n\n"
        "class _MemZipLoader(importlib.abc.Loader):\n"
        "    def __init__(self, arc, is_pkg):\n"
        "        self._arc = arc\n"
        "        self._is_pkg = is_pkg\n"
        "    def create_module(self, spec):\n"
        "        return None\n"
        "    def exec_module(self, module):\n"
        "        module.__file__ = str(_ARC_TO_BASE[self._arc] / self._arc)\n"
        "        if self._is_pkg:\n"
        "            module.__path__ = [str(_ARC_TO_BASE[self._arc] / Path(self._arc).parent)]\n"
        "        zf = _ARC_TO_ZF[self._arc]\n"
        "        code = compile(zf.read(self._arc).decode('utf-8'), module.__file__, 'exec')\n"
        "        exec(code, module.__dict__)\n\n"
        "class _MemZipFinder(importlib.abc.MetaPathFinder):\n"
        "    def find_spec(self, fullname, path=None, target=None):\n"
        "        rel = fullname.replace('.', '/')\n"
        "        if f'{rel}/__init__.py' in _ARC_TO_ZF:\n"
        "            return importlib.machinery.ModuleSpec(fullname, _MemZipLoader(f'{rel}/__init__.py', True), is_package=True)\n"
        "        if f'{rel}.py' in _ARC_TO_ZF:\n"
        "            return importlib.machinery.ModuleSpec(fullname, _MemZipLoader(f'{rel}.py', False))\n"
        "        return None\n\n"
        "def read_source(entry_name, base_dir=None):\n"
        "    register(base_dir)\n"
        "    return _ARC_TO_ZF[entry_name].read(entry_name).decode('utf-8')\n\n"
        "def register(base_dir=None):\n"
        "    global _PRIMARY_ZF\n"
        "    if _PRIMARY_ZF is None:\n"
        "        _PRIMARY_ZF = _mount_archive(_locate_archive(_XZ_NAME, base_dir, required=True))\n"
        "        for extra in _EXTRA_XZ:\n"
        "            ep = _locate_archive(extra, base_dir, required=False)\n"
        "            if ep is not None:\n"
        "                _mount_archive(ep)\n"
        "    if not any(type(f).__name__ == '_MemZipFinder' for f in sys.meta_path):\n"
        "        sys.meta_path.insert(0, _MemZipFinder())\n"
        "    return _PRIMARY_ZF\n"
    )


def _xz_pkg_launcher(xz_name: str, entry_name: str, pkg_prefix: str = "cloud_api") -> str:
    return (
        "#!/usr/bin/env python3\n"
        f'"""LZMA-compressed package ConfigMap launcher for {entry_name} (stdlib-only, readOnlyRootFS safe)."""\n'
        "from pathlib import Path\n"
        "import sys\n\n"
        "_HERE = Path(__file__).resolve().parent\n"
        "if (_HERE / 'libs.zip').is_file() and str(_HERE / 'libs.zip') not in sys.path:\n"
        "    sys.path.insert(0, str(_HERE / 'libs.zip'))\n"
        "import _swirl_pkg_xz\n"
        f"_SRC = _swirl_pkg_xz.read_source({entry_name!r}, _HERE)\n"
        'exec(compile(_SRC, __file__, "exec"), globals())\n'
    )


def _b64_xz(raw: bytes) -> str:
    return base64.b64encode(lzma.compress(raw, preset=6)).decode("ascii")


def _b64_gz(raw: bytes) -> str:
    return base64.b64encode(gzip.compress(raw, compresslevel=9, mtime=0)).decode("ascii")


def _collect_pkg_py_entries(pkg_dir: Path, lib_root: Path) -> list[tuple[str, bytes]]:
    return [
        (py_file.relative_to(lib_root).as_posix(), py_file.read_bytes())
        for py_file in sorted(pkg_dir.rglob("*.py"))
        if "__pycache__" not in py_file.parts
    ]


def _pack_bundle_scripts(
    root: Path,
    lib_root: Path,
    xz_entries: list[tuple[str, bytes]],
    data: dict[str, str],
    binary_data: dict[str, str],
) -> None:
    zip_entries: list[tuple[str, bytes]] = []
    api_entries: list[tuple[str, bytes]] = [*xz_entries]
    api_pkg = lib_root / "cloud_api"
    if api_pkg.is_dir():
        api_entries.extend(_collect_pkg_py_entries(api_pkg, lib_root))
    keep_in_zip = {"render-cloud-console.py", "cosi-garage-driver.py", "cloud_validation.py"}
    for rel in BUNDLE_SCRIPTS:
        src = root / rel
        if not src.is_file():
            raise FileNotFoundError(f"Missing bundle script: {src}")
        if src.name in keep_in_zip:
            zip_entries.append((src.name, src.read_bytes()))
            if src.name not in BUNDLE_ZIP_LIBS:
                data[src.name] = _zip_launcher("libs.zip", src.name)
        else:
            api_entries.append((src.name, src.read_bytes()))
            if src.name not in BUNDLE_ZIP_LIBS:
                data[src.name] = _xz_pkg_launcher("cloud-api.pkg.xz", src.name)
    binary_data["cloud-api.pkg.xz"] = _b64_xz(_pack_deterministic_zip(api_entries, compression=zipfile.ZIP_STORED))
    zip_entries.append(("_swirl_pkg_xz.py", _pkg_xz_loader_module("cloud-api.pkg.xz").encode("utf-8")))
    binary_data["libs.zip"] = base64.b64encode(_pack_deterministic_zip(zip_entries)).decode("ascii")


def build_bundle_configmap(root: Path = ROOT, *, namespace: str = "infra", name: str = "cloud-control-plane-bundle") -> dict:
    """Build a flat Kubernetes ConfigMap holding runtime scripts & core pricing/image JSON."""
    data: dict[str, str] = {}
    binary_data: dict[str, str] = {}
    xz_entries: list[tuple[str, bytes]] = []
    lib_root = root / "scripts/lib"
    for rel_pkg in BUNDLE_PACKAGES:
        pkg_dir = root / rel_pkg
        if not pkg_dir.is_dir():
            raise FileNotFoundError(f"Missing bundle package: {pkg_dir}")
        xz_entries.extend(_collect_pkg_py_entries(pkg_dir, lib_root))
    _pack_bundle_scripts(root, lib_root, xz_entries, data, binary_data)

    for rel_yaml, json_name in YAML_TO_JSON_CONFIGS:
        src = root / rel_yaml
        if not src.is_file():
            raise FileNotFoundError(f"Missing bundle catalogue: {src}")
        parsed = yaml.safe_load(src.read_text(encoding="utf-8"))
        data[json_name] = json.dumps(parsed, separators=(",", ":"), sort_keys=True) + "\n"

    return _make_configmap(data, namespace=namespace, name=name, binary_data=binary_data or None)


def _pack_docs_static_files(root: Path, data: dict[str, str], binary_data: dict[str, str]) -> None:
    for rel in DOCS_STATIC_FILES:
        src = root / rel
        if rel.endswith("/console/src") and src.is_dir():
            js_parts = sorted(src.glob("*.js"))
            if not js_parts:
                raise FileNotFoundError(f"No console JS modules found in: {src}")
            raw_bytes = "".join(p.read_text(encoding="utf-8") for p in js_parts).encode("utf-8")
            binary_data["console.js.xz"] = _b64_xz(raw_bytes)
            continue
        if not src.is_file():
            raise FileNotFoundError(f"Missing console UI asset: {src}")
        raw_bytes = src.read_bytes()
        if src.name == "console.js":
            binary_data["console.js.xz"] = _b64_xz(raw_bytes)
        elif src.name == "console.css":
            binary_data[f"{src.name}.gz"] = _b64_gz(raw_bytes)
        else:
            data[src.name] = raw_bytes.decode("utf-8")


def _pack_docs_python_libs(root: Path, data: dict[str, str], binary_data: dict[str, str]) -> None:
    docs_xz_entries: list[tuple[str, bytes]] = []
    for rel in DOCS_PYTHON_LIBS:
        src = root / rel
        if not src.is_file():
            raise FileNotFoundError(f"Missing docs Python library: {src}")
        docs_xz_entries.append((src.name, src.read_bytes()))
        if src.name.endswith(".py") and "-" in src.name:
            data[src.name] = _xz_pkg_launcher("docs-libs.pkg.xz", src.name)
    if docs_xz_entries:
        binary_data["docs-libs.pkg.xz"] = _b64_xz(_pack_deterministic_zip(docs_xz_entries, compression=zipfile.ZIP_STORED))


def _pack_docs_yaml_configs(root: Path, binary_data: dict[str, str]) -> None:
    for rel_yaml, json_name in DOCS_YAML_TO_JSON_CONFIGS:
        src = root / rel_yaml
        if not src.is_file():
            raise FileNotFoundError(f"Missing docs catalogue: {src}")
        parsed = yaml.safe_load(src.read_text(encoding="utf-8"))
        raw_j = (json.dumps(parsed, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
        binary_data[f"{json_name}.gz"] = _b64_gz(raw_j)


def build_docs_configmap(root: Path = ROOT, *, namespace: str = "infra", name: str = "cloud-control-plane-docs") -> dict:
    """Build a dedicated ConfigMap holding compiled offline Help Center pages, UI assets, compiler libs & catalogues."""
    data: dict[str, str] = {}
    binary_data: dict[str, str] = {}
    _pack_docs_static_files(root, data, binary_data)
    _pack_docs_python_libs(root, data, binary_data)
    _pack_docs_yaml_configs(root, binary_data)

    if (root / "docs/help/sections.yaml").is_file():
        raw_docs = (json.dumps(compile_help_docs(root), separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
        binary_data["help-docs.json.xz"] = _b64_xz(raw_docs)

    if (root / "scripts/lib/module_catalog.py").is_file():
        raw_cat = (json.dumps(compile_module_catalog(root), separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
        binary_data["module-catalog.json.gz"] = _b64_gz(raw_cat)

    return _make_configmap(data, namespace=namespace, name=name, binary_data=binary_data)


def _apply_and_restart_bundle(rendered: str, rendered_docs: str, args: argparse.Namespace) -> int:
    for payload in (rendered, rendered_docs):
        proc = subprocess.run(
            ["kubectl", "--request-timeout=30s", "apply", "--server-side", "-f", "-"],
            input=payload,
            text=True,
            capture_output=True,
            check=False,
            timeout=60,
        )
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr)
            return proc.returncode
        sys.stdout.write(proc.stdout)
    if args.restart:
        for cmd in (
            ["kubectl", "--request-timeout=30s", "-n", args.namespace, "rollout", "restart", f"deployment/{args.deployment}"],
            ["kubectl", "--request-timeout=30s", "-n", args.namespace, "rollout", "status", f"deployment/{args.deployment}", "--timeout=120s"],
        ):
            proc = subprocess.run(
                cmd, text=True, capture_output=True, check=False, stdin=subprocess.DEVNULL, timeout=150
            )
            if proc.returncode != 0:
                sys.stderr.write(proc.stderr or proc.stdout)
                return proc.returncode
            sys.stdout.write(proc.stdout)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--namespace", default="infra")
    parser.add_argument("--name", default="cloud-control-plane-bundle")
    parser.add_argument("--docs-name", default="cloud-control-plane-docs")
    parser.add_argument("--output", help="Write core bundle ConfigMap JSON to this path instead of stdout")
    parser.add_argument("--docs-output", help="Write docs/catalogues ConfigMap JSON to this path")
    parser.add_argument("--apply", action="store_true", help="Apply both ConfigMaps to the cluster via kubectl server-side apply")
    parser.add_argument("--restart", action="store_true", help="With --apply, also roll out deployment/cloud-control-plane in --namespace")
    parser.add_argument("--deployment", default="cloud-control-plane", help="Deployment name restarted by --apply --restart")
    args = parser.parse_args(argv)

    cm = build_bundle_configmap(ROOT, namespace=args.namespace, name=args.name)
    docs_cm = build_docs_configmap(ROOT, namespace=args.namespace, name=args.docs_name)
    rendered = json.dumps(cm, indent=2, sort_keys=True) + "\n"
    rendered_docs = json.dumps(docs_cm, indent=2, sort_keys=True) + "\n"

    if args.apply:
        return _apply_and_restart_bundle(rendered, rendered_docs, args)

    def _safe_write(dest: Path, content: str, label: str) -> None:
        try:
            _cv_safe_write_text(dest, content, mode=0o644, label=f"{label} ConfigMap", mkdir=True)
        except ValueError as err:
            raise SystemExit(str(err)) from None

    if args.docs_output:
        _safe_write(Path(args.docs_output), rendered_docs, "docs")

    if args.output:
        _safe_write(Path(args.output), rendered, "bundle")
    elif not args.docs_output:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
