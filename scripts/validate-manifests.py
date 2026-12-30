#!/usr/bin/env python3
"""Offline deployment validation: source inputs and installer/GitOps rendering."""

import argparse
import base64
from concurrent.futures import ProcessPoolExecutor, wait
import copy
import itertools
import json
import os
from pathlib import Path
import re
import sys

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
from manifest_checks import (  # noqa: E402
    alert_policy, argocd_probe_policy, documents, embedded_syntax, events_collector, identity, images, index,
    ingress_policy, lifecycle_policies, portal_translation, prometheus_config, require, resource_wiring, run,
    runner_priority, soc_forwarding, vulnerability_exceptions, configuration_exceptions, workload_policy, workload_priority,
    cronjob_schedule, apply_size)
from access_checks import access_groups  # noqa: E402

GROUPS = ("base", "datastores", "platform", "corp", "addons")
TOKEN = re.compile(r"__[A-Z][A-Z0-9_]+__")
DIGEST = re.compile(r"@sha256:[a-f0-9]{64}$")
FILE_MARKER = re.compile(r"^( *)# swirl-cloud:file (\S+)$", re.M)
BINARY_FILE = re.compile(r"\.(png|ico|jpe?g|gif|webp)$")
_MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^\s)]+)\)")
_ENV_PROP_RE = re.compile(r"[A-Z][A-Z0-9_]*=[^\s]*")
_GH_USES_RE = re.compile(r"^\s+(?:- )?uses:\s*(\S+)", re.M)
_PINNED_ACTION_RE = re.compile(r"@[a-f0-9]{40}$|@sha256:[a-f0-9]{64}$")
_HELM_FILES_RE = re.compile(r'\.Files\.(Get|Glob) "([^"]+)"')
_POSITIVE_INT_RE = re.compile(r"[1-9]\d*", re.ASCII)
ONBOARDING_APPLICATION = "infra/argocd/application.yaml"


def inline_files(text):
    """Fill `# swirl-cloud:file` markers as templates/resources.yaml does."""
    def body(match):
        source = ROOT / "k8s/files" / match[2]
        require(source.is_file(), f"missing k8s/files/{match[2]}")
        if BINARY_FILE.search(match[2]):
            return match[1] + base64.b64encode(source.read_bytes()).decode()
        return "\n".join(match[1] + line if line else line for line in source.read_text().removesuffix("\n").split("\n"))
    return FILE_MARKER.sub(body, text)


def comparable(doc):
    if not doc:
        return doc
    if doc["kind"] == "Application":
        doc = copy.deepcopy(doc)
        helm = doc["spec"]["source"]["helm"]
        defaults = yaml.safe_load((ROOT / "k8s/values.yaml").read_text())

        def merge(base, override):
            for key, value in override.items():
                if isinstance(value, dict) and isinstance(base.get(key), dict):
                    merge(base[key], value)
                else:
                    base[key] = value

        merge(defaults, helm.get("valuesObject", {}))
        helm["valuesObject"] = defaults
        return doc
    if doc["kind"] != "ConfigMap":
        return doc
    # JSON/YAML encoders can escape the same value differently (e.g. &).
    data = dict(doc.get("data", {}))
    for name, content in data.items():
        if name.endswith((".yaml", ".yml", ".json")):
            data[name] = list(yaml.safe_load_all(content))
    return {**doc, "data": data}


def markdown_links(path, text):
    for target in _MD_LINK_RE.findall(text):
        if not target.startswith(("http:", "https:", "mailto:", "#")):
            require((path.parent / target.split("#")[0]).exists(), f"{path.relative_to(ROOT)}: broken link {target}")


def source_syntax():
    """Every tracked or new source file parses, and Markdown links resolve."""
    files = {ROOT / name for name in run("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard").split("\0") if name}
    for path in sorted(files):
        # Packaged charts and vendored images are not text sources.
        if not path.is_file() or path.suffix == ".tgz" or BINARY_FILE.search(path.name):
            continue
        text = path.read_text()
        if path.suffix == ".py":
            compile(text, str(path), "exec")
        elif path.suffix in {".js", ".mjs"} and "darkreader" not in path.parts and "web_dark_mode" not in path.parts:
            run("node", "--check", str(path))
        elif path.suffix in {".yaml", ".yml", ".values"} and "templates" not in path.parts:
            list(yaml.safe_load_all(text))
        elif path.suffix == ".json":
            json.loads(text)
        elif path.suffix == ".md":
            markdown_links(path, text)


def platform_contract():
    """config/platform.env's properties, each declared once, with every listed manifest present."""
    contract = {}
    for line in (ROOT / "config/platform.env").read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        require(_ENV_PROP_RE.fullmatch(line), "Invalid platform.env property")
        name, value = line.split("=", 1)
        require(name not in contract, f"Duplicate platform property: {name}")
        contract[name] = value
        if name.endswith("_MANIFESTS"):
            paths = value.split(",") if value else []
            require(len(paths) == len(set(paths)), f"Duplicate manifest in {name}")
            for manifest in paths:
                require((ROOT / "k8s" / manifest).is_file(), f"{name}: missing {manifest}")
    return contract


def source_resources():
    """The manifests' documents, files inlined, each meeting the workload and image digest policy."""
    resources = []
    for group in GROUPS:
        for path in (ROOT / "k8s" / group).glob("*.yaml"):
            for doc in documents(inline_files(path.read_text())):
                workload_policy(doc)
                for image in images(doc):
                    require(DIGEST.search(image), f"{path.name}: image must have an immutable digest: {image}")
                resources.append(doc)
    return resources


def source_inputs():
    source_syntax()
    contract = platform_contract()
    resources = source_resources()
    index(resources)
    alert_policy(resources)
    runner_priority(resources)
    apply_size(resources)
    access_groups(resources)
    hosts = {rule["host"].removesuffix(".__PUBLIC_DOMAIN__") for doc in resources if doc["kind"] == "Ingress"
             for rule in doc["spec"].get("rules", []) if rule.get("host", "").endswith(".__PUBLIC_DOMAIN__")}
    require(hosts == set(contract["DEFAULT_CLOUDFLARE_HOST_LABELS"].split(",")), "Ingress and public DNS inventories differ")
    ingress_policy(contract)
    vulnerability_exceptions()
    configuration_exceptions()
    portal_translation()
    argocd_probe_policy(contract)
    for path in (ROOT / ".github/workflows").glob("*.y*ml"):
        for action in _GH_USES_RE.findall(path.read_text()):
            require(action.startswith("./") or _PINNED_ACTION_RE.search(action), f"Unpinned action: {action}")
    for path in (ROOT / "k8s/templates").iterdir():
        for method, target in _HELM_FILES_RE.findall(path.read_text()):
            require(list((ROOT / "k8s").glob(target)), f"{path.name}: missing chart {method} input {target}")
    print("[PASS] Source syntax, documentation links, manifests and deployment policy", flush=True)


# Install profiles as (high availability, Odoo scope, migration phase, shared data), in report order.
PROFILES = [(ha, apps, None, False) for ha, apps in itertools.product((False, True), repeat=2)]
PROFILES += [(True, True, phase, False) for phase in ("dynamic", "expanded", "active")]
PROFILES += [(False, True, None, True), (True, True, "active", True)]


def profile_label(ha, apps, phase, shared_data):
    label = f"upstream-{'ha' if ha else 'single'}-{'corp' if apps else 'infra'}"
    if phase:
        label += f"-{phase}-fencing"
    if shared_data:
        label += "-shared-data"
    return label


def flag(value):
    return str(value).lower()


def profile_environment(env, ha, apps, phase, shared_data):
    """The profile's render settings, and the SOC host it forwards to (empty for none)."""
    profile_env = dict(env, HIGH_AVAILABILITY_ENABLED=flag(ha))
    if shared_data and not ha:
        profile_env["PORTAL_LANGUAGE"] = "fr"  # One profile proves the French portal renders the same both ways.
    if shared_data:  # Both topologies prove the large sizing profile renders the same both ways.
        profile_env["SIZING_PROFILE"] = "large"
    soc_host = "siem.example.net" if ha and not apps and not phase else ""
    if soc_host:  # One profile forwards every source to a SOC with its own CA.
        profile_env.update(SOC_SYSLOG_HOST=soc_host, SOC_SYSLOG_CA_FILE=str(ROOT / "config/cloudflare-origin-ca.pem"),
                           SOC_SYSLOG_SOURCES="identity,kubernetes-audit,vault-audit,detection,host-journal")
    return profile_env, soc_host


def migration_values(phase, shared_data):
    """Values for the HA migration phase and shared application data (empty for neither)."""
    migration = {}
    if phase:
        migration = yaml.safe_load((ROOT / "config/postgres-ha-values.yaml").read_text())
        migration["postgresHa"]["active"] = phase == "active"
        migration.update(yaml.safe_load((ROOT / "config/kafka-ha-values.yaml").read_text()))
        migration["kafkaHa"].update(phase=phase, clusterId="8ipNY9RxQtWkattTais5yQ")
        migration["nodeFencing"] = {"enabled": True, "inventorySecret": "fixture-inventory", "nodeNames": ["fixture-node"]}
    if shared_data:
        migration.update(yaml.safe_load((ROOT / "config/application-data-values.yaml").read_text()))
        migration["applicationData"]["kafkaBrokers"] = [
            {"id": ordinal, "host": "100.100.0.10", "port": 30940 + ordinal}
            for ordinal in range(3 if phase == "active" else 1)]
    return migration


def gitops_values(helm):
    """The Application's Helm values with its parameters applied, as Argo CD passes them."""
    values = dict(helm["valuesObject"])
    for parameter in helm["parameters"]:
        target = values
        parts = parameter["name"].split(".")
        for part in parts[:-1]:
            target = target.setdefault(part, {})
        value = parameter["value"]
        if not parameter.get("forceString") and value in ("true", "false"):
            value = value == "true"
        target[parts[-1]] = value
    return values


def installer_parity(stage, runtime, apps, label):
    """Every installer manifest of the profile matches its GitOps render."""
    for group in (*GROUPS, "ha"):
        for path in (stage / "k8s" / group).glob("*.yaml"):
            if (not apps and (group == "corp" or path.name in {"corp-namespace.yaml", "descheduler.yaml"})) or path.name == "descheduler-run-job.yaml":
                continue
            for doc in documents(path.read_text()):
                require(comparable(runtime.get(identity(doc))) == comparable(doc), f"{label}: installer/GitOps mismatch in {path.relative_to(stage)}: {identity(doc)}")


def rendered_resource_policy(runtime, owned, label):
    owned_docs = []
    for doc in runtime.values():
        # Vendored dependencies own their image schema. Enforce our digest,
        # workload and embedded-script policies on platform-owned resources.
        if identity(doc) in owned:
            owned_docs.append(doc)
            workload_policy(doc)
            for image in images(doc):
                require(DIGEST.search(image), f"{label}: unpinned rendered image {image}")
            embedded_syntax(doc)
    apply_size(owned_docs)


def render_profile(output, env, ha, apps, phase, shared_data):
    """Render and check one profile. It writes only output/<label>*, passes its settings
    to each command explicitly and keeps no state, so profiles can run side by side."""
    label = profile_label(ha, apps, phase, shared_data)
    stage = output / label
    profile_env, soc_host = profile_environment(env, ha, apps, phase, shared_data)
    migration = migration_values(phase, shared_data)
    if migration:
        migration_file = output / f"{label}-values.json"
        migration_file.write_text(json.dumps(migration))
        profile_env["PLATFORM_HA_VALUES_FILE"] = str(migration_file)
    run("bash", str(ROOT / "scripts/render-cluster-config.sh"), "--output", str(stage),
        "--domain", "example.com", "--internal-domain", "internal.example.com",
        "--organization-name", "Example & Company", "--organization-slug", "example",
        "--gitlab-group", "example", "--gitlab-project", "swirl-cloud",
        "--gitops-repository", "https://github.com/example/swirl-cloud.git",
        "--cloudflare-access-team", "example", "--apps-enabled", flag(apps),
        "--descheduler-enabled", flag(apps), env=profile_env)
    application = yaml.safe_load((stage / "k8s/addons/swirl-cloud-application.yaml").read_text())
    helm = application["spec"]["source"]["helm"]
    values = gitops_values(helm)
    value_file = stage / "gitops-values.json"
    value_file.write_text(json.dumps(values))
    options = ["--namespace", "infra"]
    for profile in helm.get("valueFiles", []):
        options += ["--values", str(ROOT / "k8s" / profile)]
    options += ["--values", str(value_file)]
    run("helm", "lint", str(ROOT / "k8s"), "--strict", *options, env=env)
    rendered = run("helm", "template", "swirl-cloud", str(ROOT / "k8s"), "--skip-tests", *options, env=env)
    require(set(TOKEN.findall(rendered)) <= {"__RUNNER_TOKEN__"}, f"{label}: unresolved deployment placeholders")
    require(not FILE_MARKER.search(rendered), f"{label}: unresolved file markers")
    runtime = index(documents(rendered))
    resource_wiring(list(runtime.values()))
    lifecycle_policies(rendered, label)
    prometheus_config(runtime, stage, label)
    soc_forwarding(runtime, label, soc_host)
    events_collector(runtime, label)
    workload_priority(list(runtime.values()))
    cronjob_schedule(list(runtime.values()))
    owned = {identity(doc) for block in rendered.split("\n---")
             if "# Source: swirl-cloud/templates/" in block for doc in documents(block)}
    require(any(doc["kind"] == "Namespace" and doc["metadata"]["name"] == "apps" for doc in runtime.values()), f"{label}: missing apps foundation")
    require(any(doc["kind"] == "Deployment" and doc["metadata"]["name"] == "odoo" for doc in runtime.values()) == apps, f"{label}: incorrect Odoo scope")
    installer_parity(stage, runtime, apps, label)
    rendered_resource_policy(runtime, owned, label)
    (output / f"{label}.yaml").write_text(rendered)
    return f"[PASS] {label}: Helm lint, {len(runtime)} wired resources and installer/GitOps parity"


def render_in_worker(output, env, profile):
    """render_profile in a pool worker. Its stderr, its commands' included, goes to a file
    the parent replays in profile order, so parallel output reads as a serial run."""
    sys.stderr.flush()
    saved = os.dup(2)
    try:
        with open(output / f"{profile_label(*profile)}.stderr", "w") as log:
            os.dup2(log.fileno(), 2)
        return render_profile(output, env, *profile)
    finally:
        sys.stderr.flush()
        os.dup2(saved, 2)
        os.close(saved)


def validation_jobs():
    """Profiles rendered at once: VALIDATION_JOBS, default 1 so a run on a live platform host stays throttled."""
    value = os.environ.get("VALIDATION_JOBS") or "1"
    require(_POSITIVE_INT_RE.fullmatch(value), f"VALIDATION_JOBS must be a positive integer, not {value!r}")
    return min(int(value), len(PROFILES))


def render_profiles(output, jobs):
    # Explicit synthetic settings keep offline validation independent of the
    # operator's environment, kubeconfig and installed cluster identity.
    env = {key: value for key, value in os.environ.items() if key in {"PATH", "HOME", "TMPDIR"}}
    env.update(PYTHONDONTWRITEBYTECODE="1", KUBECONFIG="/dev/null")
    if jobs == 1:
        for profile in PROFILES:
            print(render_profile(output, env, *profile), flush=True)
        return
    # Processes, not threads: a render's own checks hold the GIL, and each worker needs its own stderr.
    with ProcessPoolExecutor(max_workers=jobs) as pool:
        futures = [(profile_label(*profile), pool.submit(render_in_worker, output, env, profile)) for profile in PROFILES]
        try:
            # Report in profile order; the first failing profile in that order fails the run.
            for label, future in futures:
                wait([future])
                log = output / f"{label}.stderr"
                if log.exists():
                    sys.stderr.write(log.read_text())
                    sys.stderr.flush()
                    log.unlink()
                print(future.result(), flush=True)
        except BaseException:
            pool.shutdown(cancel_futures=True)
            raise


def render_onboarding(output):
    # Exercise the real renderer: raw YAML substitutions can silently turn valid
    # Git branch names into booleans/numbers or prevent a default-branch switch.
    from repository_onboarding import OnboardingError, render

    fixture = output / "onboarding"
    (fixture / "infra/k8s").mkdir(parents=True)
    (fixture / "infra/argocd").mkdir()
    app_path = fixture / ONBOARDING_APPLICATION
    settings_path = fixture / "infra/onboarding-values.json"
    contract = {"application": ONBOARDING_APPLICATION, "files": [ONBOARDING_APPLICATION]}
    application = {
        "apiVersion": "argoproj.io/v1alpha1", "kind": "Application",
        "metadata": {"name": "fixture"},
        "spec": {
            "project": "default",
            "source": {"repoURL": "https://example.com/source.git", "path": "infra/k8s", "targetRevision": "HEAD"},
            "destination": {"server": "https://kubernetes.default.svc", "namespace": "apps"},
        },
    }
    context = {"DEFAULT_BRANCH": "main", "GITLAB_REPOSITORY_URL": "http://gitlab.example.internal/team/nested/app.git"}
    for branch in ("no", "true", "null", "123", "release/stable", "release's"):
        app_path.write_text(yaml.safe_dump(application))
        current = dict(context, DEFAULT_BRANCH=branch)
        render(fixture, contract, current, {})
        rendered = yaml.safe_load(app_path.read_text())
        require(rendered["spec"]["source"]["targetRevision"] == branch,
                f"Onboarding did not preserve the branch string {branch!r}")
        saved = json.loads(settings_path.read_text())
        first = app_path.read_bytes()
        render(fixture, contract, current, {})
        require(app_path.read_bytes() == first, f"Onboarding changed a current-branch rerun for {branch!r}")
        switched = dict(current, DEFAULT_BRANCH=f"next/{branch}")
        render(fixture, contract, switched, saved)
        require(yaml.safe_load(app_path.read_text())["spec"]["source"]["targetRevision"] == switched["DEFAULT_BRANCH"],
                f"Onboarding did not follow a default-branch switch from {branch!r}")
        before = (app_path.read_bytes(), settings_path.read_bytes())
        render(fixture, contract, switched, json.loads(settings_path.read_text()))
        require((app_path.read_bytes(), settings_path.read_bytes()) == before,
                f"Onboarding changed a saved-settings rerun for {branch!r}")
    for revision, previous_branch in (("unrelated", "old-default"), ("", ""), (None, None), (True, True), (123, 123)):
        application["spec"]["source"]["targetRevision"] = revision
        app_path.write_text(yaml.safe_dump(application))
        try:
            render(fixture, contract, context, {"context": {"DEFAULT_BRANCH": previous_branch}})
        except OnboardingError as error:
            require("follow the default branch" in str(error), f"Unexpected onboarding failure: {error}")
        else:
            raise ValueError(f"Onboarding accepted an unrelated or invalid revision {revision!r}")
    print("[PASS] Onboarding branch rendering, saved-settings reruns and unrelated-revision rejection", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="Private temporary directory for rendered validation manifests")
    args = parser.parse_args()
    jobs = validation_jobs()
    if args.output.is_symlink():
        raise SystemExit(f"Refusing symlinked output path: {args.output}")
    args.output.mkdir(parents=True, exist_ok=True, mode=0o700)
    source_inputs()
    render_onboarding(args.output)
    render_profiles(args.output, jobs)


if __name__ == "__main__":
    main()
