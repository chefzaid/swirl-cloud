#!/usr/bin/env python3
"""Least-privilege pure-stdlib GitLab v4 API client for GitOps MRs (TODO §67 B).

Uses a Developer-level (access_level=30) GitLab Group Access Token scoped strictly
to the installation's GitLab group (`secret/infra/cloud-control-plane-gitlab`):
  - Can read group projects & Merge Requests
  - Can create `console/*` feature branches, commit changes, and open Merge Requests
  - CANNOT push directly to protected `main` or alter group/project settings
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import os
import re
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

BRANCH_RE = re.compile(r"^console/[a-z0-9][a-z0-9._/-]{2,70}\Z")
REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,120}\Z")
SLUG_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\Z")
_YAML_ENABLED_RE = re.compile(r"^\s{2}enabled:\s*(true|false)\b")
YAML_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}\Z")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _require_pos_int(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise LiveGitLabError(f"{name} must be a positive integer", status_code=400)
    try:
        num = int(value)
    except (TypeError, ValueError):
        raise LiveGitLabError(f"{name} must be a positive integer", status_code=400) from None
    if num <= 0:
        raise LiveGitLabError(f"{name} must be a positive integer", status_code=400)
    return num


def _validate_git_ref(ref: str, name: str = "Git ref") -> str:
    branch = str(ref or "").strip() if isinstance(ref, str) else ""
    if (
        not branch
        or not REF_RE.fullmatch(branch)
        or ".." in branch
        or "//" in branch
        or branch.startswith(("/", "-"))
        or branch.endswith(("/", "."))
    ):
        raise LiveGitLabError(f"Invalid {name} {ref!r}", status_code=400)
    return branch


class LiveGitLabError(RuntimeError):
    def __init__(self, message: str, *, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def _extract_project_path(repo_url: str) -> str:
    s = (repo_url or "").strip()
    if not s:
        return ""
    s = re.sub(r"^https?://[^/]+/", "", s)
    s = re.sub(r"\.git$", "", s)
    return s.strip("/")


def _patch_two_level_toggle(raw_yaml: str, top: str, values_toggle: str, val_str: str) -> str:
    lines = raw_yaml.splitlines()
    in_block = False
    for i, line in enumerate(lines):
        if re.match(rf"^{re.escape(top)}:\s*(#.*)?$", line):
            in_block = True
            continue
        if in_block:
            if line and not line.startswith(" ") and not line.startswith("#"):
                break
            if _YAML_ENABLED_RE.match(line):
                lines[i] = f"  enabled: {val_str}"
                return "\n".join(lines) + "\n"
    suffix = f"\n# Managed via Swirl Cloud Console ({values_toggle})\n{top}:\n  enabled: {val_str}\n"
    return raw_yaml.rstrip("\n") + "\n" + suffix


def patch_values_yaml_toggle(raw_yaml: str, values_toggle: str, enabled: bool) -> str:
    """Safely append or update a dotted Helm values toggle (e.g. 'keda.enabled' or 'autoscaling.keda.enabled')."""
    if not isinstance(enabled, bool):
        raise LiveGitLabError("enabled must be a boolean", status_code=400)
    raw_toggle = (values_toggle or "").strip()
    parts = raw_toggle.split(".") if raw_toggle else []
    if (
        len(parts) < 2
        or len(parts) > 8
        or parts[-1] != "enabled"
        or any(not YAML_KEY_RE.fullmatch(p) for p in parts)
    ):
        raise LiveGitLabError(
            f"Unsupported values toggle format: {values_toggle!r} (expected '<module>.enabled' with alphanumeric/hyphen/underscore segments)",
            status_code=400,
        )
    val_str = "true" if enabled else "false"
    if len(parts) == 2:
        return _patch_two_level_toggle(raw_yaml, parts[0], values_toggle, val_str)

    # Multi-level dotted toggle (`a.b.enabled`): append nested block cleanly
    nested = [f"# Managed via Swirl Cloud Console ({values_toggle})"]
    for depth, key in enumerate(parts[:-1]):
        nested.append(f"{'  ' * depth}{key}:")
    nested.append(f"{'  ' * (len(parts) - 1)}enabled: {val_str}")
    return raw_yaml.rstrip("\n") + "\n\n" + "\n".join(nested) + "\n"


class LiveGitLabClient:
    """Pure-stdlib GitLab v4 API client for branch/commit/MR GitOps workflows."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        token: str | None = None,
        group_path: str | None = None,
        gitops_project: str | None = None,
        transport: Callable[[str, str, dict[str, Any] | None, dict[str, str]], tuple[int, str]] | None = None,
        timeout: int = 12,
    ):
        self._transport = transport
        self._timeout = timeout
        self.base_url = (base_url or os.environ.get("GITLAB_URL") or "").rstrip("/")
        if self.base_url and self._transport is None:
            parsed = urlparse(self.base_url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise LiveGitLabError(f"Invalid GITLAB_URL {self.base_url!r}: must use http:// or https://", status_code=400)
        self._token = (token if token is not None else os.environ.get("GITLAB_TOKEN") or "").strip()
        self.group_path = (group_path or os.environ.get("GITLAB_GROUP") or "").strip().strip("/")
        self.gitops_project = _extract_project_path(gitops_project or os.environ.get("GITLAB_GITOPS_PROJECT") or "")

    @property
    def available(self) -> bool:
        if self._transport is not None:
            return True
        return bool(self.base_url and self._token and self.group_path)

    @staticmethod
    def _parse_http_error(exc: HTTPError) -> str:
        with exc:
            err_body = exc.read(65536).decode("utf-8", errors="replace")
            try:
                return str(json.loads(err_body).get("message") or err_body[:240])
            except Exception:
                return err_body[:240]

    def _api_via_transport(self, method: str, path: str, body: dict[str, Any] | None, headers: dict[str, str]) -> Any:
        status, text = self._transport(method, path, body, headers)
        if status >= 400:
            raise LiveGitLabError(f"GitLab API {method} {path} failed ({status}): {text[:240]}", status_code=status)
        return json.loads(text) if text else {}

    def _api(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        if not self.available:
            raise LiveGitLabError("GitLab API credentials are not configured", status_code=503)
        headers = {"PRIVATE-TOKEN": self._token, "Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        if self._transport is not None:
            return self._api_via_transport(method, path, body, headers)

        url = f"{self.base_url}/api/v4{path}"
        req = Request(url, data=data, headers=headers, method=method)
        try:
            with urlopen(req, timeout=self._timeout) as resp:
                raw = resp.read(16 * 1024 * 1024).decode("utf-8", errors="replace")
                return json.loads(raw) if raw else {}
        except HTTPError as exc:
            raise LiveGitLabError(f"GitLab API {exc.code}: {self._parse_http_error(exc)}", status_code=exc.code) from exc
        except URLError as exc:
            raise LiveGitLabError(f"GitLab API unreachable: {exc.reason}", status_code=503) from exc

    def list_projects(self, *, search: str = "") -> dict[str, Any]:
        if not self.available:
            return {"available": False, "projects": []}
        q = "?per_page=100&include_subgroups=true&order_by=last_activity_at"
        if search.strip():
            q += f"&search={quote(search.strip(), safe='')}"
        raw = self._api("GET", f"/groups/{quote(self.group_path, safe='')}/projects{q}")
        projects = [
            {
                "id": p.get("id"),
                "name": p.get("name", ""),
                "pathWithNamespace": p.get("path_with_namespace", ""),
                "defaultBranch": p.get("default_branch") or "main",
                "webUrl": p.get("web_url", ""),
                "lastActivityAt": p.get("last_activity_at", ""),
            }
            for p in (raw or [])
        ]
        return {"available": True, "group": self.group_path, "gitopsProject": self.gitops_project, "projects": projects}

    def list_merge_requests(self, *, state: str = "opened") -> dict[str, Any]:
        if not self.available:
            return {"available": False, "mergeRequests": []}
        st = state if state in ("opened", "merged", "closed", "all") else "opened"
        raw = self._api("GET", f"/groups/{quote(self.group_path, safe='')}/merge_requests?state={st}&per_page=30")
        mrs = [
            {
                "id": m.get("id"),
                "iid": m.get("iid"),
                "projectId": m.get("project_id"),
                "title": m.get("title", ""),
                "state": m.get("state", ""),
                "sourceBranch": m.get("source_branch", ""),
                "targetBranch": m.get("target_branch", ""),
                "webUrl": m.get("web_url", ""),
                "author": (m.get("author") or {}).get("username", ""),
                "updatedAt": m.get("updated_at", ""),
            }
            for m in (raw or [])
        ]
        return {"available": True, "group": self.group_path, "mergeRequests": mrs}

    def create_commit_mr(
        self,
        project_ref: str | int,
        *,
        branch: str,
        title: str,
        description: str,
        actions: list[dict[str, str]],
        target_branch: str = "main",
        commit_message: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(branch, str) or not BRANCH_RE.fullmatch(branch) or ".." in branch or "//" in branch or branch.endswith(("/", ".")):
            raise LiveGitLabError(
                f"Branch name {branch!r} must start with 'console/' and contain no path traversal (direct pushes to main are forbidden)",
                status_code=400,
            )
        target_branch = _validate_git_ref(target_branch, "target branch")
        if not actions:
            raise LiveGitLabError("At least one file action is required", status_code=400)
        proj_enc = quote(str(project_ref), safe="")
        commit = self._api(
            "POST",
            f"/projects/{proj_enc}/repository/commits",
            {
                "branch": branch,
                "start_branch": target_branch,
                "commit_message": commit_message or title,
                "actions": actions,
            },
        )
        mr = self._api(
            "POST",
            f"/projects/{proj_enc}/merge_requests",
            {
                "source_branch": branch,
                "target_branch": target_branch,
                "title": title,
                "description": description,
                "remove_source_branch": True,
            },
        )
        return {
            "project": str(project_ref),
            "iid": mr.get("iid"),
            "title": mr.get("title", title),
            "sourceBranch": branch,
            "targetBranch": target_branch,
            "commitSha": str(commit.get("id") or "")[:12],
            "webUrl": mr.get("web_url", ""),
        }

    def open_module_toggle_mr(
        self,
        module_slug: str,
        values_toggle: str,
        *,
        enabled: bool = True,
        actor: str = "admin",
        target_branch: str = "main",
    ) -> dict[str, Any]:
        if not isinstance(enabled, bool):
            raise LiveGitLabError("enabled must be a boolean", status_code=400)
        target_branch = _validate_git_ref(target_branch, "target branch")
        slug = (module_slug or "").strip().lower()
        if not SLUG_RE.fullmatch(slug):
            raise LiveGitLabError(f"Invalid module slug: {slug!r}", status_code=400)
        if not self.gitops_project:
            raise LiveGitLabError("GITLAB_GITOPS_PROJECT is not configured", status_code=503)
        proj_enc = quote(self.gitops_project, safe="")
        file_obj = self._api(
            "GET",
            f"/projects/{proj_enc}/repository/files/{quote('k8s/values.yaml', safe='')}?ref={quote(target_branch, safe='')}",
        )
        raw_yaml = base64.b64decode(file_obj.get("content") or "").decode("utf-8")
        updated_yaml = patch_values_yaml_toggle(raw_yaml, values_toggle, enabled=enabled)
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        verb = "enable" if enabled else "disable"
        branch = f"console/module-{verb}-{slug}-{stamp}"
        return self.create_commit_mr(
            self.gitops_project,
            branch=branch,
            title=f"chore(platform): {verb} {slug} module via Swirl Cloud Console",
            description=(
                f"Opened from Swirl Cloud Console by `{actor}`.\n\n"
                f"- Module: `{slug}`\n"
                f"- Toggle: `{values_toggle}: {'true' if enabled else 'false'}`\n"
                f"- Review diff and merge to trigger Argo CD GitOps reconciliation.\n"
            ),
            actions=[{"action": "update", "file_path": "k8s/values.yaml", "content": updated_yaml}],
            target_branch=target_branch,
        )

    def open_app_onboarding_mr(
        self,
        project_ref: str | int,
        *,
        app_name: str,
        swirl_app_yaml: str,
        gitlab_ci_yaml: str,
        actor: str = "developer",
        target_branch: str = "main",
    ) -> dict[str, Any]:
        target_branch = _validate_git_ref(target_branch, "target branch")
        slug = (app_name or "").strip().lower()
        if not SLUG_RE.fullmatch(slug):
            raise LiveGitLabError(f"Invalid app name: {slug!r}", status_code=400)
        proj_enc = quote(str(project_ref), safe="")

        def _action_for(file_path: str, content: str) -> dict[str, str]:
            try:
                self._api("GET", f"/projects/{proj_enc}/repository/files/{quote(file_path, safe='')}?ref={quote(target_branch, safe='')}")
                act = "update"
            except LiveGitLabError as exc:
                if exc.status_code != 404:
                    raise
                act = "create"
            return {"action": act, "file_path": file_path, "content": content}

        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        branch = f"console/onboard-{slug}-{stamp}"
        actions = [
            _action_for("swirl-app.yaml", swirl_app_yaml),
            _action_for(".gitlab-ci.yml", gitlab_ci_yaml),
        ]
        return self.create_commit_mr(
            project_ref,
            branch=branch,
            title=f"feat(swirl): onboard {slug} via swirl-app.yaml contract",
            description=(
                f"Opened from Swirl Cloud Console App Onboarding Studio by `{actor}`.\n\n"
                f"Adds `swirl-app.yaml` and `.gitlab-ci.yml` for automated Swirl Cloud delivery.\n"
            ),
            actions=actions,
            target_branch=target_branch,
        )

    @staticmethod
    def _validate_observability_mr_inputs(kind: str, name: str, yaml_content: str) -> tuple[str, str, str, str]:
        k = (kind or "").strip().lower()
        if k not in ("alert-rule", "log-drain"):
            raise LiveGitLabError("kind must be 'alert-rule' or 'log-drain'", status_code=400)
        slug = (name or "").strip().lower()
        if not SLUG_RE.fullmatch(slug):
            raise LiveGitLabError(f"Invalid observability resource slug: {slug!r}", status_code=400)
        content = str(yaml_content or "").strip()
        if not content:
            raise LiveGitLabError("yaml_content must not be empty", status_code=400)
        if len(content.encode("utf-8")) > 65536:
            raise LiveGitLabError("yaml_content exceeds 64 KiB limit", status_code=400)
        file_path = (
            f"k8s/files/prometheus/custom-rules/{slug}.yml"
            if k == "alert-rule"
            else f"k8s/files/log-drains/{slug}.yaml"
        )
        return k, slug, content, file_path

    def open_observability_mr(
        self,
        *,
        kind: str,
        name: str,
        yaml_content: str,
        actor: str = "admin",
        target_branch: str = "main",
    ) -> dict[str, Any]:
        """Open a GitOps Merge Request on the platform repo for an alert-rule or log-drain YAML."""
        if not self.gitops_project:
            raise LiveGitLabError("GITLAB_GITOPS_PROJECT is not configured", status_code=503)
        target_branch = _validate_git_ref(target_branch, "target branch")
        k, slug, content, file_path = self._validate_observability_mr_inputs(kind, name, yaml_content)
        proj_enc = quote(self.gitops_project, safe="")
        try:
            self._api("GET", f"/projects/{proj_enc}/repository/files/{quote(file_path, safe='')}?ref={quote(target_branch, safe='')}")
            act = "update"
        except LiveGitLabError as exc:
            if exc.status_code != 404:
                raise
            act = "create"
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        branch = f"console/{k}-{slug}-{stamp}"
        return self.create_commit_mr(
            self.gitops_project,
            branch=branch,
            title=f"feat(observability): add {k} {slug} via Cloud Console",
            description=(
                f"Opened from Swirl Cloud Console by `{actor}`.\n\n"
                f"Commits `{file_path}` for declarative Argo CD reconciliation.\n"
            ),
            actions=[{"action": act, "file_path": file_path, "content": content + "\n"}],
            target_branch=target_branch,
        )

    @staticmethod
    def _match_group_member_by_email(members: list[dict[str, Any]], target: str, local_part: str) -> dict[str, Any] | None:
        fallback_match = None
        for m in (members or []):
            m_email = str(m.get("email") or "").strip().lower()
            m_user = str(m.get("username") or "").strip().lower()
            if m_email:
                if m_email == target:
                    return m
            elif m_user and m_user == local_part and fallback_match is None:
                fallback_match = m
        return fallback_match

    def _remove_group_member(self, uid: int, username: str, level: Any) -> dict[str, Any]:
        try:
            self._api("DELETE", f"/groups/{quote(self.group_path, safe='')}/members/{uid}")
            return {
                "available": True,
                "group": self.group_path,
                "found": True,
                "userId": uid,
                "username": username,
                "accessLevel": level,
                "removed": True,
                "status": "removed",
            }
        except LiveGitLabError as exc:
            return {
                "available": True,
                "group": self.group_path,
                "found": True,
                "userId": uid,
                "username": username,
                "accessLevel": level,
                "removed": False,
                "status": "insufficient_token_scope" if exc.status_code == 403 else "removal_failed",
                "note": "Keycloak OIDC sign-in is disabled and active SSO sessions terminated; Developer-scoped Console token cannot remove direct GitLab members" if exc.status_code == 403 else str(exc),
            }

    def offboard_user_by_email(self, email: str) -> dict[str, Any]:
        """Audit and revoke direct GitLab group membership for a JML leaver (graceful on Developer scope)."""
        if not self.available:
            return {"available": False, "found": False, "removed": False, "status": "gitlab_unconfigured"}
        target = (email or "").strip().lower()
        if not target or "@" not in target:
            return {"available": True, "found": False, "removed": False, "status": "invalid_email"}
        local_part = target.split("@", 1)[0]
        try:
            members = self._api(
                "GET",
                f"/groups/{quote(self.group_path, safe='')}/members/all?query={quote(local_part, safe='')}&per_page=50",
            )
        except LiveGitLabError as exc:
            return {"available": True, "found": False, "removed": False, "status": "lookup_failed", "error": str(exc)}

        matched = self._match_group_member_by_email(members or [], target, local_part)
        if not matched:
            return {
                "available": True,
                "group": self.group_path,
                "found": False,
                "removed": False,
                "status": "no_direct_group_membership",
            }
        uid = matched.get("id")
        if isinstance(uid, bool) or not isinstance(uid, int) or uid <= 0:
            return {"available": True, "group": self.group_path, "found": False, "removed": False, "status": "invalid_member_id"}
        return self._remove_group_member(uid, matched.get("username", ""), matched.get("access_level"))

    def list_pipelines(self, *, per_project: int = 4) -> dict[str, Any]:
        if not self.available:
            return {"available": False, "pipelines": [], "summary": {}}
        limit = min(max(int(per_project), 1), 10)
        proj_res = self.list_projects()
        pipelines: list[dict[str, Any]] = []
        for p in (proj_res.get("projects") or [])[:20]:
            pid = p.get("id")
            if not pid:
                continue
            try:
                rows = self._api("GET", f"/projects/{pid}/pipelines?per_page={limit}")
            except LiveGitLabError:
                continue
            for pl in (rows or []):
                pipelines.append({
                    "projectId": pid,
                    "projectName": p.get("name", ""),
                    "projectPath": p.get("pathWithNamespace", ""),
                    "pipelineId": pl.get("id"),
                    "iid": pl.get("iid"),
                    "status": str(pl.get("status") or ""),
                    "ref": str(pl.get("ref") or ""),
                    "sha": str(pl.get("sha") or "")[:12],
                    "source": str(pl.get("source") or ""),
                    "webUrl": str(pl.get("web_url") or ""),
                    "createdAt": str(pl.get("created_at") or ""),
                    "updatedAt": str(pl.get("updated_at") or ""),
                })
        pipelines.sort(key=lambda x: (x["createdAt"] or x["updatedAt"], int(x["pipelineId"] or 0)), reverse=True)
        return {
            "available": True,
            "group": self.group_path,
            "summary": {
                "total": len(pipelines),
                "success": sum(1 for x in pipelines if x["status"] == "success"),
                "running": sum(1 for x in pipelines if x["status"] in ("running", "pending", "created")),
                "failed": sum(1 for x in pipelines if x["status"] == "failed"),
            },
            "pipelines": pipelines[:60],
        }

    def retry_pipeline(self, project_id: int, pipeline_id: int) -> dict[str, Any]:
        pid = _require_pos_int(project_id, "project_id")
        plid = _require_pos_int(pipeline_id, "pipeline_id")
        res = self._api("POST", f"/projects/{pid}/pipelines/{plid}/retry")
        return {
            "projectId": pid,
            "pipelineId": res.get("id", plid),
            "status": str(res.get("status") or ""),
            "ref": str(res.get("ref") or ""),
            "webUrl": str(res.get("web_url") or ""),
        }

    def cancel_pipeline(self, project_id: int, pipeline_id: int) -> dict[str, Any]:
        pid = _require_pos_int(project_id, "project_id")
        plid = _require_pos_int(pipeline_id, "pipeline_id")
        res = self._api("POST", f"/projects/{pid}/pipelines/{plid}/cancel")
        return {
            "projectId": pid,
            "pipelineId": res.get("id", plid),
            "status": str(res.get("status") or ""),
            "ref": str(res.get("ref") or ""),
            "webUrl": str(res.get("web_url") or ""),
        }

    def trigger_pipeline(self, project_id: int, ref: str = "main") -> dict[str, Any]:
        pid = _require_pos_int(project_id, "project_id")
        branch = _validate_git_ref(ref, "Git ref")
        res = self._api("POST", f"/projects/{pid}/pipeline", body={"ref": branch})
        return {
            "projectId": pid,
            "pipelineId": res.get("id"),
            "status": str(res.get("status") or ""),
            "ref": str(res.get("ref") or branch),
            "sha": str(res.get("sha") or "")[:12],
            "webUrl": str(res.get("web_url") or ""),
        }

    def list_pipeline_jobs(self, project_id: int, pipeline_id: int) -> dict[str, Any]:
        pid = _require_pos_int(project_id, "project_id")
        plid = _require_pos_int(pipeline_id, "pipeline_id")
        rows = self._api("GET", f"/projects/{pid}/pipelines/{plid}/jobs?per_page=50")
        jobs = [
            {
                "id": j.get("id"),
                "name": str(j.get("name") or ""),
                "stage": str(j.get("stage") or ""),
                "status": str(j.get("status") or ""),
                "durationSeconds": round(float(j.get("duration") or 0.0), 1),
                "allowFailure": bool(j.get("allow_failure")),
                "runner": str((j.get("runner") or {}).get("description") or ""),
                "webUrl": str(j.get("web_url") or ""),
                "startedAt": str(j.get("started_at") or ""),
                "finishedAt": str(j.get("finished_at") or ""),
            }
            for j in (rows or [])
        ]
        return {"available": True, "projectId": pid, "pipelineId": plid, "count": len(jobs), "jobs": jobs}

    def _fetch_job_trace_raw(self, path: str, headers: dict[str, str]) -> str:
        if self._transport is not None:
            status, text = self._transport("GET", path, None, headers)
            if status >= 400:
                raise LiveGitLabError(f"GitLab API GET {path} failed ({status}): {text[:240]}", status_code=status)
            return text
        req = Request(f"{self.base_url}/api/v4{path}", headers=headers, method="GET")
        try:
            with urlopen(req, timeout=self._timeout) as resp:
                return resp.read(4 * 1024 * 1024).decode("utf-8", errors="replace")
        except HTTPError as exc:
            with exc:
                raise LiveGitLabError(f"GitLab API {exc.code}: failed to fetch job trace", status_code=exc.code) from exc
        except URLError as exc:
            raise LiveGitLabError(f"GitLab API unreachable: {exc.reason}", status_code=503) from exc

    def get_job_trace(self, project_id: int, job_id: int, *, tail_chars: int = 48_000) -> dict[str, Any]:
        pid = _require_pos_int(project_id, "project_id")
        jid = _require_pos_int(job_id, "job_id")
        if not self.available:
            raise LiveGitLabError("GitLab API credentials are not configured", status_code=503)
        headers = {"PRIVATE-TOKEN": self._token, "Accept": "text/plain"}
        raw = self._fetch_job_trace_raw(f"/projects/{pid}/jobs/{jid}/trace", headers)
        clean = ANSI_RE.sub("", raw or "").replace("\r", "")
        if isinstance(tail_chars, bool):
            raise LiveGitLabError("tail_chars must be an integer", status_code=400)
        cap = min(max(int(tail_chars), 1000), 120_000)
        return {
            "available": True,
            "projectId": pid,
            "jobId": jid,
            "truncated": len(clean) > cap,
            "trace": clean[-cap:],
        }

    def list_registry_repositories(self, *, limit: int = 100) -> dict[str, Any]:
        """List OCI container image repositories in the live sovereign GitLab Container Registry."""
        if not self.available:
            return {"available": False, "reason": "GitLab API credentials are not configured", "count": 0, "repositories": []}
        lim = min(max(int(limit or 100), 1), 100)
        rows = self._api("GET", f"/groups/{quote(self.group_path, safe='')}/registry/repositories?per_page={lim}")
        repos = []
        for r in (rows or []):
            rpath = str(r.get("path") or "")
            repos.append({
                "id": int(r.get("id") or 0),
                "projectId": int(r.get("project_id") or 0),
                "name": str(r.get("name") or ""),
                "path": rpath,
                "location": str(r.get("location") or ""),
                "createdAt": str(r.get("created_at") or ""),
                "isCache": rpath.endswith("/cache") or "/cache" in rpath,
            })
        repos.sort(key=lambda x: (x["isCache"], x["path"]))
        return {
            "available": True,
            "group": self.group_path,
            "count": len(repos),
            "appRepoCount": sum(1 for r in repos if not r["isCache"]),
            "cacheRepoCount": sum(1 for r in repos if r["isCache"]),
            "repositories": repos,
        }

    def list_registry_tags(self, project_id: int, repository_id: int, *, limit: int = 50) -> dict[str, Any]:
        """List published OCI tags for a container image repository in GitLab Container Registry."""
        pid = _require_pos_int(project_id, "project_id")
        rid = _require_pos_int(repository_id, "repository_id")
        lim = min(max(int(limit or 50), 1), 100)
        rows = self._api("GET", f"/projects/{pid}/registry/repositories/{rid}/tags?per_page={lim}")
        tags = [
            {
                "name": str(t.get("name") or ""),
                "path": str(t.get("path") or ""),
                "location": str(t.get("location") or ""),
            }
            for t in (rows or [])
        ]
        return {
            "available": True,
            "projectId": pid,
            "repositoryId": rid,
            "count": len(tags),
            "tags": tags,
        }

    def list_release_tags(self, *, max_projects: int = 12) -> dict[str, Any]:
        """List latest Git release tags and recent activity across sovereign GitLab group projects."""
        if not self.available:
            return {"available": False, "projects": []}
        projs = (self.list_projects() or {}).get("projects") or []
        out = []
        for p in projs[:max_projects]:
            pid = p.get("id")
            if not pid:
                continue
            latest_tag = ""
            tag_date = ""
            tag_count = 0
            try:
                t_rows = self._api("GET", f"/projects/{pid}/repository/tags?per_page=5&order_by=updated&sort=desc") or []
                tag_count = len(t_rows)
                if t_rows:
                    latest_tag = str(t_rows[0].get("name") or "")
                    commit = t_rows[0].get("commit") or {}
                    tag_date = str(commit.get("committed_date") or commit.get("created_at") or "")
            except LiveGitLabError:
                pass
            out.append({
                "id": pid,
                "name": p.get("name", ""),
                "pathWithNamespace": p.get("pathWithNamespace", ""),
                "defaultBranch": p.get("defaultBranch", "main"),
                "latestTag": latest_tag,
                "latestTagDate": tag_date,
                "recentTagsCount": tag_count,
                "lastActivityAt": p.get("lastActivityAt", ""),
                "webUrl": p.get("webUrl", ""),
            })
        return {
            "available": True,
            "summary": {
                "projectsScanned": len(out),
                "taggedProjects": sum(1 for x in out if x["latestTag"]),
                "untaggedProjects": sum(1 for x in out if not x["latestTag"]),
            },
            "projects": out,
        }

    @staticmethod
    def _branch_is_stale(branch: dict[str, Any], now_dt: dt.datetime, stale_days: int) -> bool:
        c_date = str((branch.get("commit") or {}).get("committed_date") or "")
        if not c_date:
            return False
        try:
            age_d = (now_dt - dt.datetime.fromisoformat(c_date.replace("Z", "+00:00"))).total_seconds() / 86400.0
            return age_d >= float(stale_days)
        except ValueError:
            return False

    def _inspect_project_branches(
        self, pid: Any, def_branch: str, now_dt: dt.datetime, stale_days: int
    ) -> tuple[int, int, int, bool, list[str]]:
        br_total = stale_cnt = merged_cnt = 0
        def_protected = False
        stale_names: list[str] = []
        try:
            branches = self._api("GET", f"/projects/{pid}/repository/branches?per_page=50") or []
            br_total = len(branches)
            for b in branches:
                bname = str(b.get("name") or "")
                if bname == def_branch:
                    def_protected = bool(b.get("protected"))
                    continue
                if b.get("merged"):
                    merged_cnt += 1
                if self._branch_is_stale(b, now_dt, stale_days):
                    stale_cnt += 1
                    if len(stale_names) < 5:
                        stale_names.append(bname)
        except LiveGitLabError:
            pass
        return br_total, stale_cnt, merged_cnt, def_protected, stale_names

    def audit_branch_hygiene(self, *, max_projects: int = 10, stale_days: int = 30) -> dict[str, Any]:
        """Audit Git branch hygiene across sovereign GitLab projects: default-branch protection, stale branches (>30d), and merged-unpruned branches."""
        if not self.available:
            return {"available": False, "summary": {}, "projects": []}
        projs = (self.list_projects() or {}).get("projects") or []
        now_dt = dt.datetime.now(dt.timezone.utc)
        out = []
        tot_branches = tot_stale = tot_merged = unprotected_defaults = 0
        for p in projs[:max_projects]:
            pid = p.get("id")
            if not pid:
                continue
            def_branch = str(p.get("defaultBranch") or "main")
            br_total, stale_cnt, merged_cnt, def_protected, stale_names = self._inspect_project_branches(
                pid, def_branch, now_dt, stale_days
            )
            tot_branches += br_total
            tot_stale += stale_cnt
            tot_merged += merged_cnt
            if not def_protected:
                unprotected_defaults += 1
            out.append({
                "id": pid,
                "project": p.get("pathWithNamespace") or p.get("name", ""),
                "defaultBranch": def_branch,
                "defaultProtected": def_protected,
                "branchesTotal": br_total,
                "staleBranches": stale_cnt,
                "mergedUnpruned": merged_cnt,
                "sampleStaleBranches": stale_names,
            })
        out.sort(key=lambda x: (x["defaultProtected"], -x["staleBranches"], x["project"]))
        return {
            "available": True,
            "summary": {
                "projectsScanned": len(out),
                "totalBranches": tot_branches,
                "staleBranches": tot_stale,
                "mergedUnpruned": tot_merged,
                "unprotectedDefaults": unprotected_defaults,
            },
            "projects": out,
        }
