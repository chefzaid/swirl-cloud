#!/usr/bin/env python3
"""Import applications from Heroku/Scalingo, Clever Cloud, Render, or Docker Compose into swirl-app.yaml (TODO §56).

Produces:
  1. <output>/swirl-app.yaml      — compact single-file contract consumable by scripts/compile-app-contract.py
  2. <output>/migration-report.md — mapped services, unmapped proprietary add-ons, Vault secrets, and data copy commands
  3. <output>/migration-report.json
"""

import argparse
import json
from pathlib import Path
import re

_ENV_KEY_SANITIZE_RE = re.compile(r"[^A-Z0-9_]")
import sys
import tomllib

_LIB_DIR = str(Path(__file__).resolve().parent / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)
from cloud_validation import safe_write_text as _cv_safe_write_text  # noqa: E402

try:
    import yaml
except ImportError:
    yaml = None

SECRET_KEY_TOKENS = ("SECRET", "PASSWORD", "TOKEN", "PRIVATE_KEY", "API_KEY", "DATABASE_URL", "REDIS_URL")

ADDON_MAP = {
    "heroku-postgresql": "postgres",
    "postgresql": "postgres",
    "postgresql-addon": "postgres",
    "postgres": "postgres",
    "pg": "postgres",
    "heroku-redis": "valkey",
    "redis": "valkey",
    "redis-addon": "valkey",
    "valkey": "valkey",
    "kafka": "kafka",
    "heroku-kafka": "kafka",
    "cellar": "bucket",
    "cellar-addon": "bucket",
    "s3": "bucket",
    "fs-bucket": "bucket",
    "clickhouse": "clickhouse",
}

DATA_COPY_COMMANDS = {
    "postgres": "pg_dump --format=custom \"$SOURCE_DATABASE_URL\" | pg_restore --no-owner --dbname \"$TARGET_DATABASE_URL\"",
    "valkey": "valkey-cli --rdb dump.rdb && valkey-cli -u \"$TARGET_VALKEY_URL\" --pipe < dump.rdb",
    "bucket": "rclone sync source-s3:$SOURCE_BUCKET swirl-s3:$TARGET_BUCKET --checksum",
    "kafka": "kafka-mirror-maker --consumer.config source.properties --producer.config target.properties",
    "clickhouse": "clickhouse-client --query \"BACKUP DATABASE app TO S3('$TARGET_S3_URI')\"",
}


class ImportErrorBase(ValueError):
    """Raised when a source project cannot be detected or parsed."""


def _parse_port(raw, default=8080):
    text = re.sub(r"/.*$", "", str(raw if raw is not None else "")).strip()
    try:
        val = int(text)
    except (TypeError, ValueError):
        return default
    return val if 1024 <= val <= 65535 else default


def _safe_write_text(path: Path, text: str, *, mode: int = 0o600) -> None:
    _cv_safe_write_text(path, text, mode=mode, label="import artifact", error_cls=ImportErrorBase)


def _slugify(name):
    slug = re.sub(r"[^a-z0-9-]+", "-", str(name or "imported-app").strip().lower()).strip("-")
    if not slug or not slug[0].isalnum():
        slug = f"app-{slug}"
    return slug[:40].rstrip("-")


def _normalize_addon(raw_addon):
    key = str(raw_addon or "").split(":", 1)[0].strip().lower()
    for pattern, mapped in ADDON_MAP.items():
        if key == pattern or pattern in key:
            return mapped
    return None


def _split_env(raw_env):
    safe_env = {}
    secret_keys = []
    for k, v in (raw_env or {}).items():
        ks = _ENV_KEY_SANITIZE_RE.sub("_", str(k).upper())
        if not ks or not ks[0].isalpha():
            continue
        if any(tok in ks for tok in SECRET_KEY_TOKENS):
            secret_keys.append(ks)
        else:
            val = v.get("value", "") if isinstance(v, dict) else ("" if v is None else str(v))
            if val != "":
                safe_env[ks] = val
    return safe_env, sorted(set(secret_keys))


def _load_yaml_or_json(path):
    text = Path(path).read_text(encoding="utf-8")
    if Path(path).suffix.lower() == ".json" or yaml is None:
        return json.loads(text)
    return yaml.safe_load(text)


def detect_source(src_dir):
    root = Path(src_dir)
    if (root / "app.json").exists() or (root / "scalingo.json").exists() or (root / "Procfile").exists():
        return "heroku"
    if (root / "clevercloud/application.json").exists() or (root / ".clever.json").exists():
        return "clever"
    if (root / "render.yaml").exists():
        return "render"
    if (root / ".qovery.yml").exists() or (root / "qovery.yaml").exists():
        return "qovery"
    if (root / "railway.json").exists() or (root / "railway.toml").exists():
        return "railway"
    if (root / "docker-compose.yml").exists() or (root / "compose.yaml").exists():
        return "compose"
    for cand in sorted(root.glob("*.y*ml")):
        text = cand.read_text(encoding="utf-8", errors="ignore")
        if "apiVersion:" in text and "kind:" in text:
            return "k8s"
    raise ImportErrorBase(
        f"Could not detect Heroku/Scalingo, Clever Cloud, Render, Qovery, Railway, Compose, or Kubernetes YAML files in {root}"
    )


def _parse_procfile_web(root: Path) -> str | None:
    procfile = root / "Procfile"
    if not procfile.exists():
        return None
    for line in procfile.read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("web:"):
            return line.split(":", 1)[1].strip()
    return None


def parse_heroku(src_dir):
    root = Path(src_dir)
    manifest = {}
    for fname in ("app.json", "scalingo.json"):
        if (root / fname).exists():
            manifest = json.loads((root / fname).read_text(encoding="utf-8"))
            break
    name = _slugify(manifest.get("name") or root.name)
    proc_web = _parse_procfile_web(root)
    mapped_data, unmapped = [], []
    for item in manifest.get("addons") or []:
        plan = item.get("plan") if isinstance(item, dict) else str(item)
        target = _normalize_addon(plan)
        if target:
            if target not in mapped_data:
                mapped_data.append(target)
        else:
            unmapped.append(str(plan))
    safe_env, secret_keys = _split_env(manifest.get("env") or {})
    port = _parse_port(safe_env.pop("PORT", "8080"))
    return {
        "source": "heroku",
        "name": name,
        "image": manifest.get("image") or f"registry.internal/imported/{name}:1.0.0",
        "port": port,
        "healthPath": "/healthz",
        "data": mapped_data,
        "env": safe_env,
        "secretKeys": secret_keys,
        "unmapped": unmapped,
        "notes": [f"Procfile web command: {proc_web}"] if proc_web else [],
    }


def parse_clever(src_dir):
    root = Path(src_dir)
    cfg = {}
    for rel in ("clevercloud/application.json", ".clever.json"):
        if (root / rel).exists():
            cfg = json.loads((root / rel).read_text(encoding="utf-8"))
            break
    app_entry = (cfg.get("apps") or [cfg])[0] if isinstance(cfg.get("apps"), list) and cfg.get("apps") else cfg
    name = _slugify(app_entry.get("name") or app_entry.get("alias") or root.name)
    raw_env = {}
    if (root / "clevercloud/env.json").exists():
        raw_env = json.loads((root / "clevercloud/env.json").read_text(encoding="utf-8"))
    elif isinstance(app_entry.get("env"), dict):
        raw_env = app_entry["env"]

    mapped_data, unmapped = [], []
    for addon in app_entry.get("addons") or cfg.get("addons") or []:
        kind = addon.get("provider") or addon.get("type") if isinstance(addon, dict) else str(addon)
        target = _normalize_addon(kind)
        if target:
            if target not in mapped_data:
                mapped_data.append(target)
        else:
            unmapped.append(str(kind))

    safe_env, secret_keys = _split_env(raw_env)
    port = _parse_port(safe_env.pop("PORT", safe_env.pop("CC_PORT", "8080")))
    return {
        "source": "clever",
        "name": name,
        "image": f"registry.internal/imported/{name}:1.0.0",
        "port": port,
        "healthPath": "/healthz",
        "data": mapped_data,
        "env": safe_env,
        "secretKeys": secret_keys,
        "unmapped": unmapped,
        "notes": [f"Clever runtime type: {app_entry.get('type', 'unknown')}"],
    }


def parse_render(src_dir):
    root = Path(src_dir)
    data = _load_yaml_or_json(root / "render.yaml") or {}
    services = data.get("services") or []
    web = next((s for s in services if s.get("type") == "web"), services[0] if services else {})
    name = _slugify(web.get("name") or root.name)
    raw_env = {}
    for item in web.get("envVars") or []:
        if isinstance(item, dict) and item.get("key"):
            raw_env[item["key"]] = item.get("value", "")
    mapped_data, unmapped = [], []
    if data.get("databases") and "postgres" not in mapped_data:
        mapped_data.append("postgres")
    for svc in services:
        stype = str(svc.get("type") or "")
        if stype in ("redis", "keyvalue"):
            if "valkey" not in mapped_data:
                mapped_data.append("valkey")
        elif stype not in ("web", "worker", "cron", ""):
            unmapped.append(f"render-service:{stype}")
    safe_env, secret_keys = _split_env(raw_env)
    port = _parse_port(safe_env.pop("PORT", "8080"))
    return {
        "source": "render",
        "name": name,
        "image": (web.get("image") or {}).get("url") if isinstance(web.get("image"), dict) else f"registry.internal/imported/{name}:1.0.0",
        "port": port,
        "healthPath": web.get("healthCheckPath") or "/healthz",
        "data": mapped_data,
        "env": safe_env,
        "secretKeys": secret_keys,
        "unmapped": unmapped,
        "notes": [f"Render blueprint services inspected: {len(services)}"],
    }


def _extract_compose_env_and_port(app_svc: dict) -> tuple[dict, list[str], int]:
    env_block = app_svc.get("environment") or {}
    if isinstance(env_block, list):
        env_dict = dict(str(item).split("=", 1) for item in env_block if "=" in str(item))
    else:
        env_dict = dict(env_block)
    safe_env, secret_keys = _split_env(env_dict)
    port = 8080
    for p in app_svc.get("ports") or []:
        cand = _parse_port(str(p).split(":")[-1], default=0)
        if 1024 <= cand <= 65535:
            port = cand
            break
    return safe_env, secret_keys, port


def parse_compose(src_dir):
    root = Path(src_dir)
    cfile = root / "docker-compose.yml" if (root / "docker-compose.yml").exists() else root / "compose.yaml"
    data = _load_yaml_or_json(cfile) or {}
    services = data.get("services") or {}
    mapped_data, unmapped = [], []
    app_name, app_svc = None, None
    for sname, scfg in services.items():
        img = str((scfg or {}).get("image") or "")
        addon_hit = _normalize_addon(img) or _normalize_addon(sname)
        if addon_hit:
            if addon_hit not in mapped_data:
                mapped_data.append(addon_hit)
        elif app_svc is None:
            app_name, app_svc = _slugify(sname), scfg or {}
        else:
            unmapped.append(f"extra-compose-service:{sname}")

    if app_svc is None:
        raise ImportErrorBase("Compose file has no application service")
    safe_env, secret_keys, port = _extract_compose_env_and_port(app_svc)
    raw_image = str(app_svc.get("image") or f"registry.internal/imported/{app_name}:1.0.0")
    if raw_image.endswith(":latest") or (":" not in raw_image.split("/")[-1] and "@" not in raw_image):
        raw_image = raw_image.split(":")[0] + ":1.0.0"
    return {
        "source": "compose",
        "name": app_name,
        "image": raw_image,
        "port": port,
        "healthPath": "/healthz",
        "data": mapped_data,
        "env": safe_env,
        "secretKeys": secret_keys,
        "unmapped": unmapped,
        "notes": [f"Primary service selected from {cfile.name}: {app_name}"],
    }


def parse_qovery(src_dir):
    root = Path(src_dir)
    qfile = root / ".qovery.yml" if (root / ".qovery.yml").exists() else root / "qovery.yaml"
    data = _load_yaml_or_json(qfile) or {}
    app = data.get("application") or {}
    name = _slugify(app.get("name") or root.name)
    mapped_data, unmapped = [], []
    for db in data.get("databases") or []:
        dtype = db.get("type") if isinstance(db, dict) else str(db)
        hit = _normalize_addon(dtype)
        if hit:
            if hit not in mapped_data:
                mapped_data.append(hit)
        else:
            unmapped.append(f"qovery-db:{dtype}")
    raw_env = {}
    env_block = app.get("environment_variables") or app.get("env") or {}
    if isinstance(env_block, list):
        for item in env_block:
            if isinstance(item, dict) and item.get("key"):
                raw_env[item["key"]] = item.get("value", "")
    elif isinstance(env_block, dict):
        raw_env = dict(env_block)
    safe_env, secret_keys = _split_env(raw_env)
    port = _parse_port(app.get("port") or safe_env.pop("PORT", "8080"))
    return {
        "source": "qovery",
        "name": name,
        "image": str(app.get("image") or f"registry.internal/imported/{name}:1.0.0"),
        "port": port,
        "healthPath": str(app.get("healthcheck_path") or "/healthz"),
        "data": mapped_data,
        "env": safe_env,
        "secretKeys": secret_keys,
        "unmapped": unmapped,
        "notes": [f"Imported from {qfile.name} (project: {app.get('project', 'default')})"],
    }


def parse_railway(src_dir):
    root = Path(src_dir)
    if (root / "railway.json").exists():
        data = json.loads((root / "railway.json").read_text(encoding="utf-8"))
        src_name = "railway.json"
    else:
        data = tomllib.loads((root / "railway.toml").read_text(encoding="utf-8"))
        src_name = "railway.toml"
    deploy = data.get("deploy") or {}
    build = data.get("build") or {}
    name = _slugify(data.get("name") or root.name)
    mapped_data, unmapped = [], []
    for svc in data.get("services") or data.get("plugins") or []:
        sname = svc.get("type") or svc.get("name") if isinstance(svc, dict) else str(svc)
        hit = _normalize_addon(sname)
        if hit:
            if hit not in mapped_data:
                mapped_data.append(hit)
        else:
            unmapped.append(f"railway-plugin:{sname}")
    safe_env, secret_keys = _split_env(data.get("variables") or {})
    port = _parse_port(safe_env.pop("PORT", "8080"))
    return {
        "source": "railway",
        "name": name,
        "image": f"registry.internal/imported/{name}:1.0.0",
        "port": port,
        "healthPath": str(deploy.get("healthcheckPath") or "/healthz"),
        "data": mapped_data,
        "env": safe_env,
        "secretKeys": secret_keys,
        "unmapped": unmapped,
        "notes": [f"Imported from {src_name} (builder: {build.get('builder', 'NIXPACKS')})"],
    }


def _extract_k8s_deployment_container_info(app_dep, root_name):
    app_name = _slugify((app_dep.get("metadata") or {}).get("name") or root_name)
    containers = (((app_dep.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or [{}]
    c0 = containers[0]
    raw_image = str(c0.get("image") or f"registry.internal/imported/{app_name}:1.0.0")
    if raw_image.endswith(":latest") or (":" not in raw_image.split("/")[-1] and "@" not in raw_image):
        raw_image = raw_image.split(":")[0] + ":1.0.0"

    port = 8080
    for p in c0.get("ports") or []:
        cp = int((p or {}).get("containerPort") or 0)
        if 1024 <= cp <= 65535:
            port = cp
            break

    probe = c0.get("readinessProbe") or c0.get("livenessProbe") or {}
    health_path = str(((probe.get("httpGet") or {}).get("path")) or "/healthz")

    raw_env, secret_keys = {}, []
    for item in c0.get("env") or []:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        if "valueFrom" in item and isinstance(item["valueFrom"], dict) and "secretKeyRef" in item["valueFrom"]:
            secret_keys.append(str(item["name"]).upper())
        elif "value" in item:
            raw_env[item["name"]] = item["value"]

    safe_env, extra_secrets = _split_env(raw_env)
    return app_name, raw_image, port, health_path, safe_env, sorted(set(secret_keys) | set(extra_secrets))


def _load_k8s_manifest_docs(root):
    if yaml is None:
        raise ImportErrorBase("PyYAML is required to import Kubernetes manifests")
    docs = []
    for f in sorted(list(root.glob("*.yaml")) + list(root.glob("*.yml"))):
        for doc in yaml.safe_load_all(f.read_text(encoding="utf-8")):
            if isinstance(doc, dict) and doc.get("apiVersion") and doc.get("kind"):
                docs.append(doc)
    if not docs:
        raise ImportErrorBase(f"No Kubernetes manifests found in {root}")
    return docs


def parse_k8s_manifests(src_dir):
    root = Path(src_dir)
    docs = _load_k8s_manifest_docs(root)

    mapped_data, unmapped = [], []
    app_dep = None
    for doc in docs:
        kind = str(doc.get("kind", ""))
        name = str((doc.get("metadata") or {}).get("name") or "")
        if kind in ("Deployment", "StatefulSet"):
            containers = (((doc.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
            first_img = str(containers[0].get("image", "")) if containers else ""
            addon_hit = _normalize_addon(first_img) or _normalize_addon(name)
            if addon_hit:
                if addon_hit not in mapped_data:
                    mapped_data.append(addon_hit)
            elif app_dep is None and kind == "Deployment":
                app_dep = doc
            else:
                unmapped.append(f"extra-k8s-{kind.lower()}:{name}")
        elif kind not in ("Service", "Ingress", "ConfigMap", "Secret", "ServiceAccount", "HorizontalPodAutoscaler", "PodDisruptionBudget"):
            unmapped.append(f"k8s-custom:{kind}/{name}")

    if app_dep is None:
        raise ImportErrorBase("Kubernetes export contains no application Deployment")

    app_name, raw_image, port, health_path, safe_env, all_secrets = _extract_k8s_deployment_container_info(app_dep, root.name)
    return {
        "source": "k8s",
        "name": app_name,
        "image": raw_image,
        "port": port,
        "healthPath": health_path,
        "data": mapped_data,
        "env": safe_env,
        "secretKeys": all_secrets,
        "unmapped": unmapped,
        "notes": [f"Imported from {len(docs)} Kubernetes/Helm manifest objects"],
    }


def import_application(src_dir, output_dir, *, source="auto"):
    chosen = detect_source(src_dir) if source == "auto" else source
    parsers = {
        "heroku": parse_heroku,
        "clever": parse_clever,
        "render": parse_render,
        "qovery": parse_qovery,
        "railway": parse_railway,
        "compose": parse_compose,
        "k8s": parse_k8s_manifests,
    }
    if chosen not in parsers:
        raise ImportErrorBase(f"Unsupported source platform {chosen!r}")
    parsed = parsers[chosen](src_dir)
    parsed["data"] = sorted(set(parsed["data"]))
    parsed["unmapped"] = sorted(set(parsed["unmapped"]))

    contract = {
        "schemaVersion": 1,
        "name": parsed["name"],
        "image": parsed["image"],
        "port": parsed["port"],
        "healthPath": parsed["healthPath"],
        "environments": ["int", "uat", "prod"],
        "replicas": {"int": 1, "uat": 2, "prod": 2},
        "data": parsed["data"],
        "env": parsed["env"],
    }

    out = Path(output_dir)
    if out.is_symlink():
        raise ImportErrorBase(f"Refusing symlinked output directory: {out}")
    out.mkdir(parents=True, exist_ok=True)
    contract_path = out / "swirl-app.yaml"
    if yaml is not None:
        _safe_write_text(contract_path, yaml.safe_dump(contract, sort_keys=False), mode=0o644)
    else:
        _safe_write_text(contract_path, json.dumps(contract, indent=2) + "\n", mode=0o644)

    data_commands = {svc: DATA_COPY_COMMANDS[svc] for svc in parsed["data"] if svc in DATA_COPY_COMMANDS}
    report = {
        "sourcePlatform": parsed["source"],
        "applicationName": parsed["name"],
        "contractPath": str(contract_path),
        "mappedDataServices": parsed["data"],
        "unmappedItems": parsed["unmapped"],
        "vaultSecretsToMigrate": parsed["secretKeys"],
        "dataMigrationCommands": data_commands,
        "notes": parsed["notes"],
    }
    _safe_write_text(out / "migration-report.json", json.dumps(report, indent=2, sort_keys=True) + "\n")

    md_lines = [
        f"# Swirl Cloud Migration Report — `{parsed['name']}` (from {parsed['source']})",
        "",
        "## Mapped Data Services",
        *([f"- `{s}`" for s in parsed["data"]] or ["- None"]),
        "",
        "## Unmapped / Proprietary Items Requiring Review",
        *([f"- `{u}`" for u in parsed["unmapped"]] or ["- None"]),
        "",
        "## Secrets Excluded From Git (Seed Into Vault)",
        *([f"- `{k}` -> `vault kv put secret/apps/{parsed['name']}/int/app {k}=...`" for k in parsed["secretKeys"]] or ["- None"]),
        "",
        "## Data Cut-Over Commands",
        *([f"- **{svc}:** `{cmd}`" for svc, cmd in data_commands.items()] or ["- None"]),
        "",
    ]
    _safe_write_text(out / "migration-report.md", "\n".join(md_lines))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_dir", help="Directory containing Heroku, Clever Cloud, Render, or Compose files")
    parser.add_argument("--output", required=True, help="Output directory for swirl-app.yaml and migration report")
    parser.add_argument("--source", choices=("auto", "heroku", "clever", "render", "qovery", "railway", "compose", "k8s"), default="auto")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary")
    args = parser.parse_args()

    try:
        report = import_application(args.source_dir, args.output, source=args.source)
    except ImportErrorBase as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"Imported {report['applicationName']} ({report['sourcePlatform']}) -> {report['contractPath']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
