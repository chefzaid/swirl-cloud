"""Project-scoped runners and Kubernetes admission for environment-aware delivery.

Only trusted platform code constructs runner pods and permissions. Application
branches may change their CI scripts, but cannot obtain a release runner token
or turn their integration Application into a production deployment. Each
project's runners live in their own namespace (gitlab-runners-<project id>)
with their own manager account, so one project's runner can neither read
another's runner tokens nor start a pod as another's release account.
"""
import base64
import copy
import hashlib
import json
from pathlib import Path
import re

_RUNNER_TOKEN_RE = re.compile(r"[A-Za-z0-9_.-]+")
from urllib.parse import quote

import yaml

from onboarding_services import HTTP, HTTPFailure, ServiceError
import sizing

ROOT = Path(__file__).resolve().parents[2]
# The instance runner's namespace, where project runners lived before they got
# their own; reconcile moves them out.
NAMESPACE = "gitlab-runners"
RUNNER_MANAGER = "runner-manager"
MANAGER = "swirl-cloud-application-delivery"
TAGS = {"int": "swirl-cloud-application-int", "release": "swirl-cloud-application-release"}
# Deploy jobs select their runner by environment tag; only the protected
# release lane accepts the uat and prod tags.
LANE_TAGS = {"int": [TAGS["int"]], "release": [TAGS["release"], "swirl-cloud-application-uat", "swirl-cloud-application-prod"]}
PROJECTS = "projects/"
RBAC_API = "rbac.authorization.k8s.io/v1"


def resource(kind, name, namespace=None, api="v1", **fields):
    metadata = {"name": name, "labels": {"app.kubernetes.io/managed-by": MANAGER}}
    if namespace:
        metadata["namespace"] = namespace
    return {"apiVersion": api, "kind": kind, "metadata": metadata, **fields}


class ApplicationDelivery:
    def __init__(self, environments):
        self.environments = environments
        self.api = environments.onboarding.api
        self.kubectl = environments.onboarding.kubectl
        self.context = environments.context
        self.project = str(self.context["GITLAB_PROJECT_ID"])
        self.app = environments.name
        if not re.fullmatch(r"[1-9]\d*", self.project, re.ASCII):
            raise ServiceError("Application delivery requires a numeric GitLab project identity")
        self.name = "gitlab-project-" + self.project
        self.namespace = "gitlab-runners-" + self.project
        self.owner = self.context["GITLAB_PROJECT_PATH"]
        self.system_id = "r_" + hashlib.sha256((self.project + ":" + self.owner).encode()).hexdigest()[:12]

    def get(self, kind, name, namespace=""):
        namespace = self.namespace if namespace == "" else namespace
        args = ["get", kind, name, "--ignore-not-found", "-o", "json"]
        if namespace:
            args.extend(["-n", namespace])
        return self.kubectl(*args)

    def apply(self, document):
        document["metadata"].setdefault("annotations", {})["swirl-cloud.io/gitlab-project"] = self.owner
        self.kubectl("apply", "--server-side", "--field-manager=" + MANAGER, "-f", "-", resource=document)

    def require_owned(self, document):
        if document and document.get("metadata", {}).get("annotations", {}).get("swirl-cloud.io/gitlab-project") != self.owner:
            raise ServiceError("A delivery resource belongs to another project; explicit migration is required")

    def project_settings(self):
        project = self.api.call("GET", PROJECTS + self.project)
        branch = self.api.call("GET", f"projects/{self.project}/repository/branches/" + quote(project["default_branch"], safe=""))
        if not branch.get("protected"):
            raise ServiceError("Protect the default branch before enabling release delivery")
        runners = self.api.call("GET", f"projects/{self.project}/runners?type=project_type&per_page=100")
        if len(runners) >= 100:
            raise ServiceError("Too many project runners to reconcile safely")
        expected = {self.name + "-" + lane for lane in TAGS}
        if (project.get("shared_runners_enabled") or project.get("group_runners_enabled") or
                any(item.get("description") not in expected for item in runners)):
            self.require_idle()
        return project

    def require_idle(self):
        jobs = self.api.call("GET", f"projects/{self.project}/jobs?scope[]=running&scope[]=pending&per_page=1")
        if jobs:
            raise ServiceError("Finish or cancel existing project jobs before changing delivery runners or their credentials")

    def foundation(self):
        """This project's runner namespace: the shared runner namespace's Pod Security
        levels, hostPath ban and ingress rules (only Prometheus connects), and a
        manager account whose rights end at this namespace."""
        baseline = list(yaml.safe_load_all((ROOT / "k8s/platform/gitlab-runner.yaml").read_text()))
        rules = next(item for item in baseline if item["kind"] == "Role" and item["metadata"]["name"] == "gitlab-runner-manager")["rules"]
        shared = next(item for item in yaml.safe_load_all((ROOT / "k8s/base/security-baseline.yaml").read_text())
                      if item and item["kind"] == "Namespace" and item["metadata"]["name"] == NAMESPACE)
        namespace = resource("Namespace", self.namespace)
        namespace["metadata"]["labels"].update({key.replace("__PUBLIC_DOMAIN__", self.context["PUBLIC_DOMAIN"]): value
                                                for key, value in shared["metadata"]["labels"].items()
                                                if key.startswith(("pod-security.kubernetes.io/", "security.__PUBLIC_DOMAIN__/"))})
        prometheus = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "infra"}},
                      "podSelector": {"matchLabels": {"app": "prometheus"}}}
        return [namespace,
            resource("NetworkPolicy", "default-deny-ingress", self.namespace, api="networking.k8s.io/v1",
                     spec={"podSelector": {}, "policyTypes": ["Ingress"]}),
            resource("NetworkPolicy", "allow-prometheus", self.namespace, api="networking.k8s.io/v1",
                     spec={"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{"from": [prometheus]}]}),
            resource("ServiceAccount", RUNNER_MANAGER, self.namespace, automountServiceAccountToken=True),
            resource("Role", RUNNER_MANAGER, self.namespace, api=RBAC_API, rules=copy.deepcopy(rules)),
            resource("RoleBinding", RUNNER_MANAGER, self.namespace, api=RBAC_API,
                     roleRef={"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": RUNNER_MANAGER},
                     subjects=[{"kind": "ServiceAccount", "name": RUNNER_MANAGER, "namespace": self.namespace}])]

    def permissions(self):
        documents = []
        for lane in TAGS:
            name = self.name + "-" + lane
            targets = {env: target for env, target in self.environments.targets.items() if lane == "release" or env == "int"}
            documents.append(resource("ServiceAccount", name, self.namespace, automountServiceAccountToken=True))
            rules = [{"apiGroups": [""], "resources": ["configmaps"],
                      "resourceNames": ["deployment-environments"], "verbs": ["get"]}]
            if targets:
                rules.append({"apiGroups": ["argoproj.io"], "resources": ["applications"],
                              "resourceNames": [self.app + "-" + env for env in targets],
                              "verbs": ["get", "patch", "update"]})
            documents.append(resource("Role", name, "infra", api=RBAC_API, rules=rules))
            documents.append(resource("RoleBinding", name, "infra", api=RBAC_API,
                roleRef={"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name},
                subjects=[{"kind": "ServiceAccount", "name": name, "namespace": self.namespace}]))
            allowed = []
            for env, target in targets.items():
                allowed.append("(" + " && ".join([
                    "object.metadata.name == " + json.dumps(self.app + "-" + env),
                    "object.spec.project == " + json.dumps(target["project"]),
                    "object.spec.destination.name == " + json.dumps(target["clusterName"]),
                    "object.spec.destination.namespace == " + json.dumps(target["namespace"]),
                    "!has(object.spec.destination.server)",
                    "object.spec.source.path == " + json.dumps("infra/environments/" + env),
                ]) + ")")
            expression = " && ".join([
                "!(has(object.spec.sources))", "has(object.spec.source)",
                "object.spec.source.repoURL == " + json.dumps(self.context["GITLAB_REPOSITORY_URL"]),
                "object.spec.source.targetRevision.matches('^[0-9a-f]{40}$')",
                # Jobs only update: an Application on another repository stays there, even
                # one whose name this project's contract happens to claim.
                "(oldObject == null || (has(oldObject.spec.source) && has(oldObject.spec.source.repoURL) && "
                "oldObject.spec.source.repoURL == object.spec.source.repoURL))",
                "(!has(object.operation) || object.operation == null || "
                "(oldObject != null && has(oldObject.operation) && object.operation == oldObject.operation))",
                "(" + (" || ".join(allowed) or "false") + ")",
            ])
            documents.append(resource("ValidatingAdmissionPolicy", name, api="admissionregistration.k8s.io/v1", spec={
                "failurePolicy": "Fail", "matchConstraints": {"resourceRules": [{"apiGroups": ["argoproj.io"],
                    "apiVersions": ["v1alpha1"], "operations": ["CREATE", "UPDATE"], "resources": ["applications"]}]},
                "matchConditions": [{"name": "delivery-service-account", "expression":
                    "request.userInfo.username == " + json.dumps(f"system:serviceaccount:{self.namespace}:{name}")}],
                "validations": [{"expression": expression,
                    "message": "Delivery must retain its registered application, environment, repository and immutable revision."}]}))
            documents.append(resource("ValidatingAdmissionPolicyBinding", name, api="admissionregistration.k8s.io/v1",
                spec={"policyName": name, "validationActions": ["Deny"]}))
        return documents

    def application_specs(self, env, target):
        expected = {"project": target["project"], "destination": {"name": target["clusterName"], "namespace": target["namespace"]}}
        return expected, {"repoURL": self.context["GITLAB_REPOSITORY_URL"], "path": "infra/environments/" + env}

    def existing_applications(self):
        """This project's existing Applications by environment, refused when one of
        their names is held by another target or repository. Runs before any
        delivery right is installed, so a contract claiming another application's
        name never gets rights over that application's Applications."""
        found = {}
        for env, target in self.environments.targets.items():
            existing = self.get("application", self.app + "-" + env, "infra")
            if existing:
                expected, source = self.application_specs(env, target)
                spec = existing.get("spec", {})
                if (any(spec.get(key) != value for key, value in expected.items()) or
                        any(spec.get("source", {}).get(key) != value for key, value in source.items()) or spec.get("sources")):
                    raise ServiceError("An existing Application belongs to another delivery target or repository")
            found[env] = existing
        return found

    def prepare_applications(self):
        if not self.environments.targets:
            return
        existing = self.existing_applications()
        template = yaml.safe_load((self.environments.checkout.root / self.environments.contract["application"]).read_text())
        revision = self.environments.checkout.git("rev-parse", "HEAD")
        if not re.fullmatch(r"[0-9a-f]{40}", revision):
            raise ServiceError("Application bootstrap requires its published configuration commit")
        for env, target in self.environments.targets.items():
            name = self.app + "-" + env
            expected, source = self.application_specs(env, target)
            if existing[env]:
                continue
            sync_policy = {key: value for key, value in template["spec"].get("syncPolicy", {}).items() if key != "automated"}
            sync_opts = list(sync_policy.get("syncOptions") or [])
            if "RespectIgnoreDifferences=true" not in sync_opts:
                sync_opts.append("RespectIgnoreDifferences=true")
            sync_policy["syncOptions"] = sync_opts
            reloader_expr = '.spec.template.metadata.annotations."reloader.stakater.com/last-reloaded-from"'
            ignore_diffs = list(template["spec"].get("ignoreDifferences") or [])
            ignore_diffs.extend(
                rule
                for rule in ({"group": "apps", "kind": rk, "jqPathExpressions": [reloader_expr]} for rk in ("Deployment", "StatefulSet", "DaemonSet"))
                if rule not in ignore_diffs
            )
            app = resource("Application", name, "infra", api="argoproj.io/v1alpha1",
                spec={**expected, "source": {**source, "targetRevision": revision},
                      "syncPolicy": sync_policy, "ignoreDifferences": ignore_diffs})
            # No automated sync: the first CI publication supplies runtime files
            # and enables reconciliation. Jobs never receive Application create.
            self.apply(app)

    def sizing_profile(self):
        return sizing.recorded() or sizing.STANDARD

    def runner_resources(self):
        baseline = list(yaml.safe_load_all((ROOT / "k8s/platform/gitlab-runner.yaml").read_text()))
        config = next(item["data"]["config.template.toml"] for item in baseline if item["kind"] == "ConfigMap" and item["metadata"]["name"] == "gitlab-runner-config")
        # Project runners follow the platform's sizing profile, like the instance runner.
        config = sizing.apply_replacements(config, "platform/gitlab-runner.yaml", "ConfigMap/gitlab-runner-config",
                                           self.sizing_profile())
        prefix, body = config.split("[[runners]]", 1)
        # Branch and release jobs never share a writable cache volume. GitLab
        # artifacts carry verified build outputs between jobs instead.
        body = body.split("[[runners.kubernetes.volumes.pvc]]", 1)[0]
        body += '\n    [[runners.kubernetes.volumes.empty_dir]]\n      name = "cache"\n      mount_path = "/cache"\n'
        blocks = []
        for lane in TAGS:
            block = body.replace('name = "swirl-cloud-kubernetes"', 'name = ' + json.dumps(self.name + "-" + lane))
            block = block.replace('service_account = "gitlab-ci-job"', 'service_account = ' + json.dumps(self.name + "-" + lane))
            block = block.replace("__RUNNER_TOKEN__", "__RUNNER_" + lane.upper() + "_TOKEN__")
            blocks.append("[[runners]]" + block)
        config = (prefix + "\n".join(blocks)).replace("__INTERNAL_DNS_ZONE__", self.context["INTERNAL_DNS_ZONE"])
        if config.count('namespace = "' + NAMESPACE + '"') != len(TAGS):
            raise ServiceError("The runner configuration no longer names its job namespace as expected")
        config = config.replace('namespace = "' + NAMESPACE + '"', 'namespace = ' + json.dumps(self.namespace))
        config = re.sub(r"(?m)^#.*\n", "", config)
        deployment = copy.deepcopy(next(item for item in baseline if item["kind"] == "Deployment"))
        deployment = json.loads(json.dumps(deployment).replace("__PUBLIC_DOMAIN__", self.context["PUBLIC_DOMAIN"]))
        deployment["metadata"] = resource("Deployment", self.name, self.namespace)["metadata"]
        deployment["spec"]["selector"]["matchLabels"] = {"app": self.name}
        pod = deployment["spec"]["template"]
        pod["metadata"]["labels"] = {"app": self.name}
        pod["spec"]["serviceAccountName"] = RUNNER_MANAGER
        pod["metadata"]["annotations"]["swirl-cloud.io/runner-config"] = hashlib.sha256(config.encode()).hexdigest()
        container = pod["spec"]["containers"][0]
        container["args"] = ['install -d -m 0700 /home/gitlab-runner/.gitlab-runner\n'
            + "printf '%s\\n' " + self.system_id + ' > /home/gitlab-runner/.gitlab-runner/.runner_system_id\n'
            +
            'sed -e "s|__RUNNER_INT_TOKEN__|${RUNNER_INT_TOKEN}|g" -e "s|__RUNNER_RELEASE_TOKEN__|${RUNNER_RELEASE_TOKEN}|g" '
            '/config/config.template.toml > /home/gitlab-runner/.gitlab-runner/config.toml\n'
            'exec gitlab-runner run --config=/home/gitlab-runner/.gitlab-runner/config.toml --user=gitlab-runner --working-directory=/home/gitlab-runner']
        container["env"] = [{"name": "RUNNER_" + lane.upper() + "_TOKEN", "valueFrom": {"secretKeyRef": {
            "name": self.name, "key": lane + "-token"}}} for lane in TAGS]
        pod["spec"]["volumes"][0]["configMap"]["name"] = self.name
        return [resource("ConfigMap", self.name, self.namespace, data={"config.template.toml": config}), deployment]

    def runner_token(self, identity, lane, saved):
        """The saved token while GitLab still verifies it for this runner, otherwise a reset one."""
        token = saved.get(lane + "-token") if saved.get(lane + "-id") == str(identity) else None
        if token:
            try:
                verified = HTTP(self.api.url, self.api.headers).request("POST", "/runners/verify", {
                    "token": token, "system_id": self.system_id})
                if verified.get("id") != identity:
                    token = None
            except HTTPFailure as error:
                if error.status not in (401, 403):
                    raise
                token = None
        if not token:
            self.require_idle()
            token = self.api.call("POST", f"runners/{identity}/reset_authentication_token")["token"]
        return token

    def register_runner(self, lane, saved):
        """(id, token) of the lane's project runner, registered or brought to the desired settings."""
        description = self.name + "-" + lane
        runners = self.api.call("GET", f"projects/{self.project}/runners?type=project_type&per_page=100")
        matches = [item for item in runners if item.get("description") == description]
        if len(matches) > 1 or len(runners) >= 100:
            raise ServiceError("Ambiguous project runner inventory; reconcile duplicate registrations explicitly")
        desired = {"description": description, "tag_list": LANE_TAGS[lane], "locked": True, "run_untagged": False,
                   "access_level": "ref_protected" if lane == "release" else "not_protected", "paused": False}
        if matches:
            identity = matches[0]["id"]
            current = self.api.call("GET", f"runners/{identity}")
            if current.get("runner_type") != "project_type" or [item["id"] for item in current.get("projects", [])] != [int(self.project)]:
                raise ServiceError("A delivery runner is assigned to another project")
            token = self.runner_token(identity, lane, saved)
            self.api.call("PUT", f"runners/{identity}", desired)
        else:
            result = self.api.call("POST", "user/runners", {**desired, "runner_type": "project_type", "project_id": int(self.project)})
            identity, token = result["id"], result["token"]
        return identity, token

    def apply_runner_resources(self, saved):
        for document in self.runner_resources():
            existing = self.get(document["kind"], self.name)
            self.require_owned(existing)
            if document["kind"] == "Deployment":
                template = document["spec"]["template"]
                annotations = template["metadata"]["annotations"]
                annotations["swirl-cloud.io/runner-credentials"] = hashlib.sha256(json.dumps(saved, sort_keys=True).encode()).hexdigest()
                template_hash = hashlib.sha256(json.dumps(template, sort_keys=True).encode()).hexdigest()
                if existing and existing["spec"]["template"]["metadata"].get("annotations", {}).get("swirl-cloud.io/runner-template") != template_hash:
                    self.require_idle()
                annotations["swirl-cloud.io/runner-template"] = template_hash
            self.apply(document)

    def isolate_project(self, runner_ids):
        self.api.call("PUT", PROJECTS + self.project, {"shared_runners_enabled": False,
            "group_runners_enabled": False, "ci_separated_caches": True,
            "ci_config_path": ".gitlab-ci.yml", "ci_push_repository_for_job_token_allowed": True})
        # Unassign legacy project runners from this project, without deleting
        # their registration or affecting any other application's runner.
        runners = self.api.call("GET", f"projects/{self.project}/runners?type=project_type&per_page=100")
        for runner in runners:
            if runner["id"] not in runner_ids:
                self.api.call("DELETE", f"projects/{self.project}/runners/{runner['id']}")
        project = self.api.call("GET", PROJECTS + self.project)
        if project.get("shared_runners_enabled") is not False or project.get("group_runners_enabled") is not False:
            raise ServiceError("GitLab did not isolate this project's delivery runners")

    def reconcile(self):
        self.project_settings()
        # Runners from before per-project namespaces move out of the shared one,
        # between jobs: their job accounts lose their rights when this one's take over.
        legacy = self.get("deployment", self.name, NAMESPACE)
        self.require_owned(legacy)
        if legacy:
            self.require_idle()
        secret = self.get("secret", self.name) or self.get("secret", self.name, NAMESPACE)
        self.require_owned(secret)
        saved = {key: base64.b64decode(value).decode() for key, value in (secret or {}).get("data", {}).items()}
        self.existing_applications()
        # Install the complete boundary before registering any eligible runner.
        for document in self.foundation() + self.permissions():
            existing = self.get(document["kind"], document["metadata"]["name"], document["metadata"].get("namespace"))
            self.require_owned(existing)
            self.apply(document)
        if legacy:
            self.kubectl("delete", "deployment", self.name, "-n", NAMESPACE, "--wait=true", "--timeout=120s")
        self.prepare_applications()
        runner_ids = []
        for lane in TAGS:
            identity, token = self.register_runner(lane, saved)
            if not _RUNNER_TOKEN_RE.fullmatch(token):
                raise ServiceError("GitLab returned an unsupported runner token format")
            runner_ids.append(identity)
            saved.update({lane + "-id": str(identity), lane + "-token": token})
            # Save at once, so an interruption never leaves a usable token only in memory.
            self.apply(resource("Secret", self.name, self.namespace, type="Opaque",
                data={key: base64.b64encode(value.encode()).decode() for key, value in saved.items()}))
        self.apply_runner_resources(saved)
        self.kubectl("rollout", "status", "deployment/" + self.name, "-n", self.namespace, "--timeout=120s")
        # The shared namespace keeps nothing of this project: its old token copy,
        # configuration and job accounts go once the runner runs here.
        legacy_objs = (
            (kind, name, self.get(kind, name, NAMESPACE))
            for kind, name in (("secret", self.name), ("configmap", self.name),
                               *(("serviceaccount", self.name + "-" + lane) for lane in TAGS))
        )
        for kind, name, existing in ((k, n, obj) for k, n, obj in legacy_objs if obj):
            self.require_owned(existing)
            self.kubectl("delete", kind, name, "-n", NAMESPACE, "--wait=false")
        self.isolate_project(runner_ids)
