"""Policy checks for scripts/validate-manifests.py: resource wiring and the workload,
probe, alert, lifecycle, vulnerability-exception, Prometheus, Argo CD and ingress policies."""

import datetime
import functools
from pathlib import Path
import json
import re
import shutil
import subprocess
import tempfile

import yaml

ROOT = Path(__file__).resolve().parents[2]
VEX_JUSTIFICATIONS = {"component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
                      "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"}
TRAEFIK_CRD = "@kubernetescrd"
PROMETHEUS_RULES = "rules.yaml"
SYSLOG_CA_FILE = "tls.ca_file"

_INLINE_IMAGE_RE = re.compile(r'''\bimage:\s*['"]([^'"]+)['"]''')
_PROBE_ENV_VAR_RE = re.compile(r"\$\(([A-Za-z_]\w*)\)", re.ASCII)
_ILM_CALL_SPLIT_RE = re.compile(r"\bcurl\s|\n")
_ILM_PUT_RE = re.compile(r'-X PUT\b|"PUT"')
_ILM_POLICY_PATH_RE = re.compile(r"/_ilm/policy/([\w.-]+)")
_ILM_LIFECYCLE_NAME_RE = re.compile(r'"index\.lifecycle\.name"\s*:\s*"([^"]+)"')
_VEX_CHART_RE = re.compile(r"[a-z0-9-]+@\d+\.\d+\.\d+")
_VEX_IMAGE_RE = re.compile(r"[a-z0-9]+([._/-][a-z0-9]+)*")
_VEX_VULN_ID_RE = re.compile(r"(CVE-\d{4}-\d{4,}|GHSA(-[a-z0-9]{4}){3}|SUSE-SU-\d{4}:\d+-\d+)")
_LOWER_SLUG_RE = re.compile(r"[a-z0-9-]+")
_K8S_LABEL_NAME_RE = re.compile(r"[a-z0-9]([-a-z0-9.]{0,61}[a-z0-9])?")
_TRIVY_KSV_ID_RE = re.compile(r"KSV-\d{4}")
_TRIVY_ACCEPTED_RECORD_RE = re.compile(r"swirl_cloud:trivy_\w+_accepted")
_INFRA_TRAEFIK_MW_RE = re.compile(r"infra-(.+)@kubernetescrd")
_RUNNER_PRIORITY_CLASS_RE = re.compile(r'^\s*priority_class_name = "([^"]+)"', re.M)
_FLUENT_SECTION_RE = re.compile(r"\[[A-Z]+\]")
_FLUENT_KV_RE = re.compile(r"(\S+)\s+(\S.*)")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*command, **kwargs):
    kwargs.setdefault("timeout", 600)
    kwargs.setdefault("stdin", subprocess.DEVNULL)
    return subprocess.check_output(command, text=True, cwd=ROOT, **kwargs)


def documents(text):
    return [doc for doc in yaml.safe_load_all(text) if isinstance(doc, dict) and doc.get("kind")]


def identity(doc):
    meta = doc.get("metadata", {})
    return doc.get("apiVersion"), doc["kind"], meta.get("namespace", ""), meta.get("name", meta.get("generateName"))


def index(resources):
    result = {}
    for doc in resources:
        key = identity(doc)
        require(key not in result, f"Duplicate resource: {key}")
        result[key] = doc
    return result


def images(value):
    if isinstance(value, dict):
        for key, child in value.items():
            if key in {"image", "imageName"} and isinstance(child, str):
                yield child
            elif key == "expression" and isinstance(child, str):
                yield from _INLINE_IMAGE_RE.findall(child)
            yield from images(child)
    elif isinstance(value, list):
        for child in value:
            yield from images(child)


def workload_policy(doc):
    spec = doc.get("spec", {})
    if doc["kind"] == "CronJob":
        spec = spec["jobTemplate"]["spec"]
    if doc["kind"] not in {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}:
        return
    pod = spec["template"]["spec"]
    label = "/".join(str(part) for part in identity(doc))
    require(isinstance(pod.get("automountServiceAccountToken"), bool), f"{label}: declare token mounting intent")
    for container in pod.get("initContainers", []) + pod.get("containers", []):
        for budget in ("requests", "limits"):
            values = container.get("resources", {}).get(budget, {})
            require(values.get("cpu") and values.get("memory"), f"{label}/{container['name']}: missing {budget}")
        probe_policy(f"{label}/{container['name']}", container)


def probe_policy(label, container):
    """A loaded node answers slowly: a restart or a removal from its Service must wait for a real failure."""
    liveness = container.get("livenessProbe")
    if liveness:
        require(liveness.get("timeoutSeconds", 1) >= 5, f"{label}: a liveness probe needs a timeout of 5 seconds or more")
        require(liveness.get("periodSeconds", 10) * liveness.get("failureThreshold", 3) >= 60,
                f"{label}: a liveness probe must fail for a minute before a restart")
    readiness = container.get("readinessProbe")
    if readiness:
        require(readiness.get("timeoutSeconds", 1) >= 3, f"{label}: a readiness probe needs a timeout of 3 seconds or more")
    literal = {env["name"] for env in container.get("env", []) if "value" in env}
    for kind in ("startupProbe", "livenessProbe", "readinessProbe"):
        command = " ".join((container.get(kind) or {}).get("exec", {}).get("command", []))
        for name in _PROBE_ENV_VAR_RE.findall(command):
            require(name in literal, f"{label}: {kind} expands $({name}) only from a literal env value")


def embedded_syntax(doc):
    if doc["kind"] != "ConfigMap":
        return
    for name, content in ((k, v) for k, v in doc.get("data", {}).items() if isinstance(v, str)):
        if name.endswith(".py"):
            compile(content, name, "exec")
        elif name.endswith(".sh"):
            subprocess.run(["bash", "-n"], input=content, text=True, check=True, timeout=120)
        elif name.endswith((".js", ".mjs")):
            with tempfile.NamedTemporaryFile(suffix=Path(name).suffix, mode="w") as script:
                script.write(content)
                script.flush()
                run("node", "--check", script.name)


def wiring_index(resources):
    """Resources by (kind, namespace, name), with the few separately installed owners."""
    by_name = {(doc["kind"], doc["metadata"].get("namespace", ""), doc["metadata"]["name"]): doc for doc in resources}
    # Vault and Argo CD are separate Helm releases; these roles are Kubernetes
    # built-ins. The fencing inventory belongs to the explicit validation fixture.
    external = {
        ("ServiceAccount", "infra", "vault"): {},
        ("Service", "infra", "vault"): {"spec": {"ports": [{"port": 8200}]}},
        ("Service", "infra", "argocd-server"): {"spec": {"ports": [{"port": 80}]}},
        ("ClusterRole", "", "cluster-admin"): {},
        ("ClusterRole", "", "view"): {},
        ("ClusterRole", "", "system:auth-delegator"): {},
        ("Secret", "infra", "fixture-inventory"): {},
        # configure-application-data.py owns this persistent Secret; its guarded
        # preparation must complete before the opt-in Redis auth profile runs.
        ("Secret", "infra", "application-redis-auth"): {"data": {"auth": "fixture", "users.acl": "fixture"}},
        # configure-application-data.py --mail owns the relay's logins (optional until then).
        ("Secret", "infra", "mail-relay-users"): {"data": {"SMTPD_SASL_USERS": "fixture", "sender_login_maps": "fixture"}},
        # The separately installed Traefik chart owns this entrypoint middleware.
        ("Middleware", "infra", "forwarded-headers"): {},
        ("ConfigMap", "infra", "ingress-proxy-trust"): {"data": {"trustedIPs": "fixture-edge-cidrs"}},
    }
    for key, doc in external.items():
        by_name.setdefault(key, doc)
    for doc in resources:
        if doc["kind"] == "ExternalSecret":
            target = doc["spec"].get("target", {}).get("name", doc["metadata"]["name"])
            by_name[("Secret", doc["metadata"]["namespace"], target)] = doc
    return by_name


def provided_keys(target):
    """The keys a Secret, ConfigMap or ExternalSecret provides, or None when they cannot be inferred offline."""
    if target.get("kind") != "ExternalSecret":
        return set(target.get("data", {})) | set(target.get("stringData", {})) | set(target.get("binaryData", {}))
    template = target["spec"].get("target", {}).get("template")
    keys = set((template or {}).get("data", {}))
    # ESO's default Replace policy emits template outputs only.
    # Dynamic template/provider keys cannot be inferred offline.
    if template and template.get("templateFrom"):
        return None
    if template is None or template.get("mergePolicy", "Replace") == "Merge":
        if target["spec"].get("dataFrom"):
            return None
        keys.update(entry["secretKey"] for entry in target["spec"].get("data", []))
    return keys


def resolve_reference(by_name, kind, namespace, name, owner, key=None, optional=False):
    target = by_name.get((kind, namespace, name))
    require(optional or target is not None, f"{owner}: missing {kind} {namespace}/{name}")
    if target is not None and key and not optional:
        keys = provided_keys(target)
        if keys is not None:
            require(key in keys, f"{owner}: missing {kind} key {namespace}/{name}:{key}")
    return target


def route_references(doc, owner, reference):
    """Traefik annotations name Middlewares and ServersTransports of the route's own namespace."""
    namespace = doc["metadata"].get("namespace", "")
    annotations = doc["metadata"].get("annotations") or {}
    middlewares = annotations.get("traefik.ingress.kubernetes.io/router.middlewares", "")
    for middleware in filter(None, middlewares.split(",")):
        prefix = f"{namespace}-"
        require(middleware.startswith(prefix) and middleware.endswith(TRAEFIK_CRD),
                f"{owner}: middleware must belong to the route namespace: {middleware}")
        reference("Middleware", namespace, middleware[len(prefix):-len(TRAEFIK_CRD)], owner)
    transport = annotations.get("traefik.ingress.kubernetes.io/service.serverstransport")
    if transport:
        prefix = f"{namespace}-"
        require(transport.startswith(prefix) and transport.endswith(TRAEFIK_CRD),
                f"{owner}: invalid local ServersTransport: {transport}")
        reference("ServersTransport", namespace, transport[len(prefix):-len(TRAEFIK_CRD)], owner)


def source_references(namespace, source, owner, reference):
    """A volume or projected source's ConfigMap and Secret, with each key it projects."""
    for resource, field in (("ConfigMap", "configMap"), ("Secret", "secret")):
        if field in source:
            value = source[field]
            target = value.get("name", value.get("secretName"))
            for key in [None, *(item["key"] for item in value.get("items", []))]:
                reference(resource, namespace, target, owner, key, value.get("optional", False))


def volume_references(namespace, pod, owner, reference):
    for volume in pod.get("volumes", []):
        if "persistentVolumeClaim" in volume:
            reference("PersistentVolumeClaim", namespace, volume["persistentVolumeClaim"]["claimName"], owner)
        for source in [volume, *volume.get("projected", {}).get("sources", [])]:
            source_references(namespace, source, owner, reference)


def container_references(namespace, container, volumes, owner, reference):
    """A container's mounts name pod volumes; its environment names ConfigMaps and Secrets (and their keys)."""
    for mount in container.get("volumeMounts", []) + container.get("volumeDevices", []):
        require(mount["name"] in volumes, f"{owner}/{container['name']}: missing volume {mount['name']}")
    env_refs = (
        (resource, entry.get("valueFrom", {}).get(field))
        for entry in container.get("env", [])
        for resource, field in (("ConfigMap", "configMapKeyRef"), ("Secret", "secretKeyRef"))
    )
    for resource, value in env_refs:
        if value:
            reference(resource, namespace, value["name"], owner, value["key"], value.get("optional", False))
    env_from_refs = (
        (resource, entry[field])
        for entry in container.get("envFrom", [])
        for resource, field in (("ConfigMap", "configMapRef"), ("Secret", "secretRef"))
        if field in entry
    )
    for resource, value in env_from_refs:
        reference(resource, namespace, value["name"], owner, optional=value.get("optional", False))


def pod_references(doc, spec, owner, reference):
    """References of a pod template; returns the (namespace, labels, pod, owner) of the pods it creates."""
    kind, namespace, name = doc["kind"], doc["metadata"].get("namespace", ""), doc["metadata"]["name"]
    template = spec.get("template", {})
    if "spec" not in template:
        return []
    pod = template["spec"]
    labels = template.get("metadata", {}).get("labels", {})
    pods = [(namespace, labels, pod, owner)]
    if kind == "StatefulSet":
        reference("Service", namespace, spec["serviceName"], owner)
        for ordinal in range(spec.get("replicas", 1)):
            pods.append((namespace, {**labels, "statefulset.kubernetes.io/pod-name": f"{name}-{ordinal}"}, pod, owner))
    account = pod.get("serviceAccountName", "default")
    if account != "default":
        reference("ServiceAccount", namespace, account, owner)
    for secret in pod.get("imagePullSecrets", []):
        reference("Secret", namespace, secret["name"], owner)
    volumes = {volume["name"] for volume in pod.get("volumes", [])}
    volumes.update(claim["metadata"]["name"] for claim in spec.get("volumeClaimTemplates", []))
    volume_references(namespace, pod, owner, reference)
    for container in pod.get("initContainers", []) + pod.get("containers", []):
        container_references(namespace, container, volumes, owner, reference)
    return pods


def binding_references(doc, owner, reference):
    """Role bindings name their role and service accounts; admission policy bindings their policy."""
    kind, namespace = doc["kind"], doc["metadata"].get("namespace", "")
    if kind in {"RoleBinding", "ClusterRoleBinding"}:
        role = doc["roleRef"]
        reference(role["kind"], namespace if role["kind"] == "Role" else "", role["name"], owner)
        for subject in doc.get("subjects", []):
            if subject["kind"] == "ServiceAccount":
                reference("ServiceAccount", subject.get("namespace", namespace), subject["name"], owner)
    if kind in {"MutatingAdmissionPolicyBinding", "ValidatingAdmissionPolicyBinding"}:
        reference(kind.removesuffix("Binding"), "", doc.get("spec", {})["policyName"], owner)


def service_selection(namespace, spec, owner, pods, by_name):
    """A Service selects rendered pods, which name every named target port."""
    selector = spec["selector"]
    selected = [(pod, workload) for ns, labels, pod, workload in pods if ns == namespace
                and all(labels.get(key) == value for key, value in selector.items())]
    # CloudNativePG supplies the primary pod after reconciling its Cluster.
    cluster = selector.get("cnpg.io/cluster")
    operator_owned = (("Cluster", namespace, cluster) in by_name
                      and selector == {"cnpg.io/cluster": cluster, "cnpg.io/instanceRole": "primary"})
    require(selected or operator_owned, f"{owner}: selector matches no workload: {selector}")
    for port in spec.get("ports", []):
        target = port.get("targetPort", port["port"])
        if isinstance(target, str):
            for pod, workload in selected:
                require(any(value.get("name") == target and value.get("protocol", "TCP") == port.get("protocol", "TCP")
                            for container in pod.get("containers", []) for value in container.get("ports", [])),
                        f"{owner}: named port {target} missing on {workload}")


def ingress_backends(namespace, spec, owner, reference):
    """An Ingress uses Traefik and names existing Service ports."""
    require(spec.get("ingressClassName") == "traefik", f"{owner}: unexpected ingress controller")
    backends = [path["backend"] for rule in spec.get("rules", []) for path in rule.get("http", {}).get("paths", [])]
    if "defaultBackend" in spec:
        backends.append(spec["defaultBackend"])
    for backend in backends:
        if "service" in backend:
            service = backend["service"]
            target = reference("Service", namespace, service["name"], owner)
            port = service["port"]
            require(any(value.get("name") == port["name"] if "name" in port else value["port"] == port["number"]
                        for value in target["spec"].get("ports", [])), f"{owner}: missing Service port {service}")


def resource_wiring(resources):
    """Resolve chart-owned references and the few separately installed owners."""
    by_name = wiring_index(resources)
    reference = functools.partial(resolve_reference, by_name)
    pods = []
    for doc in resources:
        kind = doc["kind"]
        namespace = doc["metadata"].get("namespace", "")
        name = doc["metadata"]["name"]
        owner = f"{kind} {namespace}/{name}"
        route_references(doc, owner, reference)
        spec = doc.get("spec", {})
        if kind == "CronJob":
            spec = spec["jobTemplate"]["spec"]
        pods += pod_references(doc, spec, owner, reference)
        binding_references(doc, owner, reference)

    for doc in resources:
        kind, namespace, name = doc["kind"], doc["metadata"].get("namespace", ""), doc["metadata"]["name"]
        spec = doc.get("spec", {})
        owner = f"{kind} {namespace}/{name}"
        if kind == "Service" and spec.get("selector"):
            service_selection(namespace, spec, owner, pods, by_name)
        if kind == "Ingress":
            ingress_backends(namespace, spec, owner, reference)


def alert_policy(resources):
    """Every alert names an owner and links to its section of the runbook guide."""
    runbooks = ROOT / "docs/guides/alert-runbooks.md"
    anchors = {line[4:].strip().lower() for line in runbooks.read_text().splitlines() if line.startswith("### ")}
    for doc in resources:
        if doc["kind"] != "ConfigMap" or PROMETHEUS_RULES not in doc.get("data", {}):
            continue
        for group in yaml.safe_load(doc["data"][PROMETHEUS_RULES])["groups"]:
            for rule in group["rules"]:
                if "alert" not in rule:
                    continue
                name = rule["alert"]
                require(rule.get("labels", {}).get("owner"), f"alert {name}: missing owner label")
                url = rule.get("annotations", {}).get("runbook_url", "")
                require(url.endswith("docs/guides/alert-runbooks.md#" + name.lower()), f"alert {name}: missing runbook_url")
                require(name.lower() in anchors, f"alert {name}: no section in {runbooks.relative_to(ROOT)}")


def lifecycle_policies(rendered, label):
    """Every Elasticsearch index.lifecycle.name is a policy that a rendered job or init container PUTs."""
    # One curl invocation or script line per call, so a GET or DELETE does not count.
    calls = _ILM_CALL_SPLIT_RE.split(rendered.replace("\\\n", " "))
    stored = {name for call in calls if _ILM_PUT_RE.search(call)
              for name in _ILM_POLICY_PATH_RE.findall(call)}
    named = set(_ILM_LIFECYCLE_NAME_RE.findall(rendered))
    require(named, f"{label}: no index.lifecycle.name found; update the lifecycle policy check")
    require(named <= stored, f"{label}: lifecycle policies never stored: {', '.join(sorted(named - stored))}")


def vulnerability_exceptions():
    """Each exception names one repository and one finding, an owner, a reason and a bounded expiry.
    Expiry is not compared with today: an expired entry only stops subtracting its finding."""
    path = ROOT / "k8s/files/vulnerability-exceptions.yaml"
    entries = (yaml.safe_load(path.read_text()) or {}).get("exceptions") or []
    seen = set()
    for number, entry in enumerate(entries, 1):
        label = f"{path.relative_to(ROOT)} entry {number}"
        fields = {"image", "vulnerability", "owner", "triaged", "expires", "reason", "status"}
        require(fields <= set(entry) <= fields | {"justification", "chart"}, f"{label}: unexpected fields")
        require("chart" not in entry or _VEX_CHART_RE.fullmatch(str(entry["chart"])),
                f"{label}: chart is <chart>@<version>, the chart whose default image was triaged")
        require(entry["status"] in ("not_affected", "affected"), f"{label}: status must be not_affected or affected")
        require((entry["status"] == "not_affected") == (entry.get("justification") in VEX_JUSTIFICATIONS),
                f"{label}: not_affected needs an OpenVEX justification, affected takes none")
        require(_VEX_IMAGE_RE.fullmatch(str(entry["image"])),
                f"{label}: image is a repository without registry, tag or digest")
        # Trivy reports SUSE base-image findings under the SUSE advisory's ID.
        require(_VEX_VULN_ID_RE.fullmatch(str(entry["vulnerability"])),
                f"{label}: vulnerability must be one CVE, GHSA or SUSE advisory ID")
        require(str(entry["owner"]).strip() and str(entry["reason"]).strip(), f"{label}: owner and reason are required")
        require(all(isinstance(entry[key], str) for key in ("triaged", "expires")), f"{label}: quote the dates")
        triaged, expires = (datetime.date.fromisoformat(entry[key]) for key in ("triaged", "expires"))
        require(0 <= (expires - triaged).days <= 92, f"{label}: expires within 92 days of its triage")
        key = (entry["image"], entry["vulnerability"])
        require(key not in seen, f"{label}: duplicate exception {key}")
        seen.add(key)


CONFIGURATION_KINDS = {"DaemonSet", "Deployment", "StatefulSet", "CronJob", "Pod", "Role", "ClusterRole"}
# Checks the owner may accept for every workload at once (kind and namespace "*"): the
# user and group ID rule only (owner's decision of 2026-12-11).
RULE_WIDE_CHECKS = {"KSV-0020", "KSV-0021"}


def trivy_report_name(kind, name):
    """The name Trivy Operator gives a resource's report when the resource's name is not
    a valid label value: FNV-1a of "(string)<name>", in Kubernetes' safe encoding."""
    digest = 0x811C9DC5
    for byte in f"(string){name}".encode():
        digest = ((digest ^ byte) * 0x01000193) & 0xFFFFFFFF
    alphabet = "bcdfghjklmnpqrstvwxz2456789"
    return f"{kind.lower()}-" + "".join(alphabet[ord(c) % len(alphabet)] for c in str(digest))


def _validate_configuration_exception_entry(path, number, entry, reports, ids, used):
    label = f"{path.relative_to(ROOT)} entry {number}"
    cluster = entry.get("kind") == "ClusterRole"
    fields = {"id", "kind", "names", "owner", "reviewed", "review_by", "reason"} | (set() if cluster else {"namespace", "checks"})
    require(set(entry) == fields, f"{label}: fields must be {', '.join(sorted(fields))}")
    rule_wide = entry.get("kind") == "*"
    require(entry["kind"] in CONFIGURATION_KINDS or rule_wide,
            f"{label}: kind must be one of {', '.join(sorted(CONFIGURATION_KINDS))}, or * for a rule-wide acceptance")
    if rule_wide:
        require(entry.get("namespace") == "*" and entry.get("names") == [".+"]
                and set(entry.get("checks") or []) <= RULE_WIDE_CHECKS and entry.get("checks"),
                f"{label}: a rule-wide entry has namespace \"*\", names [\".+\"] and only {', '.join(sorted(RULE_WIDE_CHECKS))}")
    require(_LOWER_SLUG_RE.fullmatch(str(entry["id"])) and entry["id"] not in ids, f"{label}: id must be unique, lower case")
    ids.add(entry["id"])
    require(entry["names"] and all(isinstance(n, str) and n for n in entry["names"]), f"{label}: names are required")
    for name in entry["names"]:
        require('"' not in name and "|" not in name and "\\" not in name, f"{label}: {name}: one name per item, no quotes")
        re.compile(name)
    if cluster:
        for name in entry["names"]:
            if not _K8S_LABEL_NAME_RE.fullmatch(name):
                require(name in reports, f"{label}: {name} needs its report name under reports")
                used.add(name)
    else:
        require(rule_wide or _LOWER_SLUG_RE.fullmatch(str(entry["namespace"])), f"{label}: one namespace")
        require(entry["checks"] and all(_TRIVY_KSV_ID_RE.fullmatch(str(c)) for c in entry["checks"]),
                f"{label}: checks are Trivy IDs, KSV-NNNN")
        require(len(set(entry["checks"])) == len(entry["checks"]), f"{label}: duplicate checks")
    require(str(entry["owner"]).strip() and len(str(entry["reason"]).strip()) >= 40, f"{label}: owner and a reason are required")
    require(all(isinstance(entry[key], str) for key in ("reviewed", "review_by")), f"{label}: quote the dates")
    reviewed, review_by = (datetime.date.fromisoformat(entry[key]) for key in ("reviewed", "review_by"))
    require(0 <= (review_by - reviewed).days <= 183, f"{label}: review_by within 183 days of reviewed")


def configuration_exceptions():
    """Each accepted Trivy configuration finding names its component, the exact checks
    (all of a cluster role), an owner, a reason and a review at most 183 days after the
    last. A cluster role Trivy reports under a hashed name carries that name."""
    path = ROOT / "k8s/files/configuration-exceptions.yaml"
    data = yaml.safe_load(path.read_text())
    reports = data.get("reports") or {}
    for name, report in reports.items():
        require(report == trivy_report_name("ClusterRole", name), f"{path.name}: {name} is reported as {trivy_report_name('ClusterRole', name)}")
    ids, used = set(), set()
    for number, entry in enumerate(data.get("exceptions") or [], 1):
        _validate_configuration_exception_entry(path, number, entry, reports, ids, used)
    require(used == set(reports), f"{path.name}: unused report names {', '.join(sorted(set(reports) - used))}")
    return data.get("exceptions") or []


# The per-check compliance tests (tests/prometheus/compliance-checks*.yaml) drive the
# catalog's checks, whose rules no profile changes, through days of evaluation: they
# run in the smallest and the fullest profile only, every other rule test in all.
COMPLIANCE_CHECK_PROFILES = {"upstream-single-infra", "upstream-ha-corp-active-fencing-shared-data"}


def prometheus_config(runtime, stage, label=None):
    """The rendered Prometheus configuration and rules pass promtool and the rule unit tests in tests/prometheus."""
    config = runtime[("v1", "ConfigMap", "infra", "prometheus-config")]["data"]
    for name, content in config.items():
        (stage / name).write_text(content)
    # Only syntax: the referenced rule and credential files exist in the pod, not here.
    run("promtool", "check", "config", "--syntax-only", str(stage / "prometheus.yml"))
    run("promtool", "check", "rules", str(stage / PROMETHEUS_RULES))
    exceptions = yaml.safe_load((ROOT / "k8s/files/vulnerability-exceptions.yaml").read_text())["exceptions"]
    recorded = [rule for group in yaml.safe_load(config[PROMETHEUS_RULES])["groups"] for rule in group["rules"]
                if rule.get("record") == "swirl_cloud:vulnerability_exception"]
    require(len(recorded) == len(exceptions), "rendered rules miss vulnerability exceptions")
    accepted = [rule for group in yaml.safe_load(config[PROMETHEUS_RULES])["groups"] for rule in group["rules"]
                if _TRIVY_ACCEPTED_RECORD_RE.fullmatch(rule.get("record", ""))]
    require(len(accepted) == len(configuration_exceptions()), "rendered rules miss configuration exceptions")
    for path in sorted((ROOT / "tests/prometheus").glob("*.yaml")):
        if path.name.startswith("compliance-checks") and label is not None and label not in COMPLIANCE_CHECK_PROFILES:
            continue
        test = yaml.safe_load(path.read_text())
        test["rule_files"] = [str(stage / PROMETHEUS_RULES)]
        (stage / path.name).write_text(yaml.safe_dump(test, sort_keys=False))
        run("promtool", "test", "rules", str(stage / path.name))


def argocd_probe_policy(contract):
    """The separately installed Argo CD release follows the probe policy; chart 10.18.0 defaults to 1-second probes."""
    require(contract["DEFAULT_ARGOCD_CHART_VERSION"] == "10.18.0", "Argo CD chart changed: recheck its probe defaults here")
    values = yaml.safe_load((ROOT / "config/argocd-values.yaml").read_text())
    default = {"timeoutSeconds": 1, "periodSeconds": 10, "failureThreshold": 3}
    for component, kinds in (("server", ("livenessProbe", "readinessProbe")), ("repoServer", ("livenessProbe", "readinessProbe")),
                             ("controller", ("readinessProbe",))):
        settings = values.get(component) or {}
        probe_policy(f"config/argocd-values.yaml: {component}",
                     {kind: {**default, **(settings.get(kind) or {})} for kind in kinds})


def helm_layer(base, override):
    # Helm merges maps across values files, replaces lists and drops nulls.
    result = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = helm_layer(result[key], value)
        elif value is None:
            result.pop(key, None)
        else:
            result[key] = value
    return result


def entry_point_middlewares(profile, values, defined):
    """Every middleware an entry point names is defined in the values' extraObjects."""
    for entry, port in (values.get("ports") or {}).items():
        for middleware in ((port or {}).get("http") or {}).get("middlewares") or []:
            name = _INFRA_TRAEFIK_MW_RE.fullmatch(middleware)
            require(name and name[1] in defined, f"{profile}: entry point {entry} uses undefined middleware {middleware}")


def traefik_profile(profile, values, headers):
    """One Traefik values profile: probe policy, defined entry-point middlewares and the edge's HTTPS headers."""
    probe_policy(f"{profile}: traefik", {
        "livenessProbe": {"timeoutSeconds": 2, "periodSeconds": 10, "failureThreshold": 3, **(values.get("livenessProbe") or {})},
        "readinessProbe": {"timeoutSeconds": 2, **(values.get("readinessProbe") or {})}})
    for container in (values.get("deployment") or {}).get("additionalContainers") or []:
        probe_policy(f"{profile}: {container['name']}", container)
    defined = {doc["metadata"]["name"]: doc for doc in values.get("extraObjects") or []
               if doc["kind"] == "Middleware" and doc["metadata"]["namespace"] == "infra"}
    entry_point_middlewares(profile, values, defined)
    chain = (((values.get("ports") or {}).get("websecure") or {}).get("http") or {}).get("middlewares") or []
    require(defined.get("security-headers", {}).get("spec") == {"headers": headers}
            and [m for m in chain if m.startswith(("infra-forwarded-headers@", "infra-security-headers@"))]
            == ["infra-forwarded-headers@kubernetescrd", "infra-security-headers@kubernetescrd"],
            f"{profile}: HTTPS origin headers differ from the Cloudflare edge policy")


def ingress_policy(contract):
    """Entry-point middlewares of the separately installed Traefik release and its edge header policy."""
    # The zone setting configure-cloudflare.sh applies; configure-ingress.sh renders its max-age (0 when disabled).
    require(re.fullmatch(r"\d+", contract.get("DEFAULT_CLOUDFLARE_HSTS_MAX_AGE", ""), re.ASCII), "Invalid default HSTS max-age")
    cloudflare = (ROOT / "scripts/configure-cloudflare.sh").read_text()
    payload = re.search(r"strict_transport_security:\{enabled:\$enabled,max_age:\$max_age,"
                        r"include_subdomains:(\$enabled|true|false),preload:(true|false),nosniff:(true|false)\}", cloudflare)
    require(payload and 'ENABLE_HSTS="${CLOUDFLARE_ENABLE_HSTS:-true}"' in cloudflare
            and 'HSTS_MAX_AGE="${CLOUDFLARE_HSTS_MAX_AGE:-$DEFAULT_CLOUDFLARE_HSTS_MAX_AGE}"' in cloudflare,
            "scripts/configure-cloudflare.sh: HSTS inputs or security_header payload not recognized")
    for path in ("scripts/configure-ingress.sh", "scripts/configure-deployment-environments.py"):
        source = (ROOT / path).read_text()
        require(all(name in source for name in ("__HSTS_MAX_AGE__", "CLOUDFLARE_ENABLE_HSTS", "DEFAULT_CLOUDFLARE_HSTS_MAX_AGE")),
                f"{path}: origin HSTS is not rendered from the Cloudflare inputs")
    headers = {"stsSeconds": "__HSTS_MAX_AGE__", "stsIncludeSubdomains": payload[1] != "false",
               "stsPreload": payload[2] == "true", "contentTypeNosniff": payload[3] == "true"}
    base = yaml.safe_load((ROOT / "config/traefik-values.yaml").read_text())
    ha = helm_layer(base, yaml.safe_load((ROOT / "config/traefik-ha-values.yaml").read_text()))
    for profile, values in (("config/traefik-values.yaml", base), ("config/traefik-ha-values.yaml layered", ha)):
        # Traefik chart 42.4.1 probe defaults (timeouts of 2 seconds) apply where the values set none.
        require(contract["DEFAULT_TRAEFIK_CHART_VERSION"] == "42.4.1", "Traefik chart changed: recheck its probe defaults here")
        traefik_profile(profile, values, headers)


def portal_translation():
    """Every portal description has French and German text in files/homepage-{fr,de}.yaml, with no stale entries."""
    english = set(re.findall(r"^\s+description: (.+)$", (ROOT / "k8s/platform/homepage.yaml").read_text(), re.M))
    for lang in ("fr", "de"):
        localized = yaml.safe_load((ROOT / f"k8s/files/homepage-{lang}.yaml").read_text())
        require(english == set(localized), f"k8s/files/homepage-{lang}.yaml differs from the portal descriptions: "
                + ", ".join(sorted(english ^ set(localized))))


def runner_priority(resources):
    """Every runner configuration names a rendered PriorityClass; Kubernetes rejects job pods otherwise."""
    classes = {doc["metadata"]["name"] for doc in resources if doc["kind"] == "PriorityClass"}
    for doc in resources:
        for name, content in (doc.get("data") or {}).items() if doc["kind"] == "ConfigMap" else ():
            if name.endswith(".toml") and "[runners.kubernetes]" in str(content):
                named = _RUNNER_PRIORITY_CLASS_RE.findall(content)
                require(named and set(named) <= classes,
                        f"ConfigMap {doc['metadata']['name']}: runners need priority_class_name of a rendered PriorityClass")


# Client-side apply copies the whole object into its last-applied-configuration
# annotation, and annotations are limited to 256 KiB: a larger object fails every
# sync of the root Application, and every wave after it, until it is applied
# server-side. The margin leaves room for the annotations Argo CD adds.
APPLY_ANNOTATION_LIMIT = 200 * 1024


def apply_size(resources):
    """Objects too large for client-side apply ask Argo CD for server-side apply."""
    for doc in resources:
        options = (doc.get("metadata", {}).get("annotations") or {}).get("argocd.argoproj.io/sync-options", "")
        size = len(json.dumps(doc, separators=(",", ":")))
        require(size <= APPLY_ANNOTATION_LIMIT or "ServerSideApply=true" in options,
                f"{doc['kind']}/{doc['metadata'].get('name')}: {size // 1024} KiB is too large for client-side apply; "
                "annotate it argocd.argoproj.io/sync-options: ServerSideApply=true")


def cronjob_schedule(resources):
    """Every CronJob runs one job at a time, ends, and keeps being scheduled after
    an outage: without startingDeadlineSeconds the controller stops starting a
    CronJob for good once it has missed more than 100 schedules."""
    for doc in resources:
        if doc["kind"] != "CronJob":
            continue
        label = f"CronJob/{doc['metadata'].get('name')}"
        spec = doc["spec"]
        require(spec.get("concurrencyPolicy") in ("Forbid", "Replace"), f"{label}: set concurrencyPolicy Forbid (or Replace)")
        for key, value in (("startingDeadlineSeconds", spec.get("startingDeadlineSeconds")),
                           ("jobTemplate activeDeadlineSeconds", spec["jobTemplate"]["spec"].get("activeDeadlineSeconds"))):
            require(isinstance(value, int) and not isinstance(value, bool) and value > 0, f"{label}: set {key}")


def workload_priority(resources):
    """Every workload names a rendered PriorityClass, so eviction and preemption follow a stated order."""
    classes = {doc["metadata"]["name"] for doc in resources if doc["kind"] == "PriorityClass"}
    for doc in resources:
        if doc["kind"] in {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}:
            spec = doc["spec"]["jobTemplate"]["spec"] if doc["kind"] == "CronJob" else doc["spec"]
            named = spec["template"]["spec"].get("priorityClassName")
        elif doc["kind"] == "Cluster":
            named = doc["spec"].get("priorityClassName")
        else:
            continue
        label = doc["metadata"].get("name") or doc["metadata"].get("generateName")
        require(named in classes, f"{doc['kind']}/{label}: name a rendered PriorityClass (base/security-baseline.yaml)")


def fluent_bit_sections(text):
    """Classic Fluent Bit configuration as [(section, {key: value})], rejecting lines it would not parse."""
    sections = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _FLUENT_SECTION_RE.fullmatch(stripped):
            sections.append((stripped[1:-1], {}))
            continue
        pair = _FLUENT_KV_RE.fullmatch(stripped)
        require(pair and sections and line.startswith("    "), f"Fluent Bit configuration line {number} does not parse: {line!r}")
        sections[-1][1][pair[1].lower()] = pair[2]
    return sections


def events_collector(runtime, label):
    """One collector ships Kubernetes events: its pipeline parses, and a resent event overwrites itself."""
    found = {(doc["kind"], doc["metadata"].get("name")): doc for doc in runtime.values()}
    sections = fluent_bit_sections(found[("ConfigMap", "fluent-bit-config")]["data"]["events.conf"])
    inputs = [keys["name"] for kind, keys in sections if kind == "INPUT"]
    outputs = [keys for kind, keys in sections if kind == "OUTPUT"]
    require(inputs == ["kubernetes_events"], f"{label}: the events collector reads only Kubernetes events")
    require(len(outputs) == 1 and outputs[0]["name"] == "es" and outputs[0].get("generate_id") == "On",
            f"{label}: the events collector needs one Elasticsearch output with Generate_ID On")
    deployment = found[("Deployment", "kubernetes-events")]["spec"]
    require(deployment["replicas"] == 1 and deployment["strategy"]["type"] == "Recreate",
            f"{label}: run exactly one events collector")
    mounts = {mount["mountPath"]: mount.get("subPath") for container in deployment["template"]["spec"]["containers"]
              for mount in container.get("volumeMounts", [])}
    require(mounts.get("/fluent-bit/etc/fluent-bit.conf") == "events.conf", f"{label}: the events collector does not run events.conf")
    rules = found[("ClusterRole", "kubernetes-events")]["rules"]
    require(any("events" in rule["resources"] and "watch" in rule["verbs"] for rule in rules),
            f"{label}: the events collector may not watch events")


def soc_forwarding(runtime, label, host):
    """The SOC syslog output exists only when configured, verifies its peer, and every file it names is mounted."""
    found = {(doc["kind"], doc["metadata"].get("name")): doc for doc in runtime.values()
             if doc["metadata"].get("namespace") == "host-agents"}
    config = found[("ConfigMap", "fluent-bit-config")]["data"]
    daemonset = found[("DaemonSet", "fluent-bit")]["spec"]["template"]["spec"]
    mounts = {mount["mountPath"]: mount.get("subPath") for container in daemonset["containers"]
              for mount in container.get("volumeMounts", []) if mount["name"] == "config"}
    sections = fluent_bit_sections(config["fluent-bit.conf"])
    for kind, keys in ((k, v) for k, v in sections if k in ("FILTER", "OUTPUT")):
        require("name" in keys and ("match" in keys or "match_regex" in keys), f"{label}: Fluent Bit {kind} without Name or Match")
    emitters = [keys["emitter_name"] for _, keys in sections if "emitter_name" in keys]
    require(len(emitters) == len(set(emitters)), f"{label}: Fluent Bit emitter names repeat")
    outputs = [keys for kind, keys in sections if kind == "OUTPUT" and keys["name"] == "syslog"]
    if not host:
        require(not outputs and "soc-forwarding.lua" not in config, f"{label}: SOC forwarding rendered without a host")
        return
    require(len(outputs) == 1, f"{label}: expected one SOC syslog output")
    output = outputs[0]
    require(output["host"] == host and output["mode"] == "tls" and output["tls.verify"] == "On"
            and output["tls.verify_hostname"] == "On", f"{label}: the SOC output must verify the peer {host} over TLS")
    files = [keys["script"] for kind, keys in sections if kind == "FILTER" and keys["name"] == "lua"] + [output.get(SYSLOG_CA_FILE)]
    for path in filter(None, files):
        require(mounts.get(path) in config, f"{label}: {path} is not mounted from the Fluent Bit ConfigMap")
    if output.get(SYSLOG_CA_FILE):
        require("-----BEGIN CERTIFICATE-----" in config[mounts[output[SYSLOG_CA_FILE]]], f"{label}: the SOC CA is not a certificate")
    luajit = shutil.which("luajit")
    if luajit:
        with tempfile.NamedTemporaryFile("w", suffix=".lua") as script:
            script.write(config["soc-forwarding.lua"])
            script.flush()
            compiled = subprocess.run([luajit, "-bl", script.name], capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
            require(compiled.returncode == 0, f"{label}: soc-forwarding.lua does not compile: {compiled.stderr.strip()}")
