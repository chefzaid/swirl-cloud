#!/usr/bin/env python3
"""Change records: every change to the platform and production in one list.

  ./install.sh --change-log [--since 2026-11-01] [--format markdown|json]

Assembled read-only from what already records changes: commits to this
repository's deployed configuration (k8s/, config/), Argo CD's sync history of
the root Application and production Applications, installer and Ansible runs
(/var/lib/swirl-cloud/install-runs) and just-in-time administrator grants
(Elasticsearch access-grants). Each entry names who, the approver where one is
recorded, the revision, the result and the way back; entries without an approver
are flagged for review (ISO/IEC 27001 A.8.32). Secret values are never read.
"""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
from elastic_shell import ES_CURL  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RUNS = Path("/var/lib/swirl-cloud/install-runs")


def run(*command, stdin=None):
    kw = {"capture_output": True, "text": True, "timeout": 120}
    if stdin is not None:
        kw["input"] = stdin
    else:
        kw["stdin"] = subprocess.DEVNULL
    result = subprocess.run(command, **kw)
    if result.returncode:
        raise RuntimeError(f"{command[0]}: {(result.stderr.strip().splitlines() or ['failed'])[-1][:200]}")
    return result.stdout


def when(text):
    value = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def entry(at, change, who, approved, revision, result, back, source):
    return {"at": when(at).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "change": change, "who": who or "unknown",
            "approved_by": approved or "", "revision": revision or "", "result": result, "way_back": back, "source": source}


def git_changes(since):
    output = run("git", "-C", str(ROOT), "log", f"--since={since.isoformat()}", "--format=%H%x1f%an%x1f%aI%x1f%s",
                 "--", "k8s", "config")
    rows = []
    for line in output.splitlines():
        sha, author, at, subject = line.split("\x1f", 3)
        rows.append(entry(at, f"Platform configuration: {subject}", author, "", sha[:12], "pushed to main",
                          f"git revert {sha[:12]}", "git"))
    return rows


def application_syncs(name, history, since):
    rows = []
    for previous, item in zip([None] + history[:-1], history):
        if when(item.get("deployedAt", "1970-01-01T00:00:00Z")) < since:
            continue
        revision = item.get("revision") or ",".join(item.get("revisions") or [])
        back = f"argocd app rollback {name} {previous['id']}" if previous else "no earlier sync recorded"
        rows.append(entry(item["deployedAt"], f"Deployed {name}", item.get("initiatedBy", {}).get("username") or
                          ("automated sync" if item.get("initiatedBy", {}).get("automated") else ""),
                          "", revision[:12], "synced", back, "argocd"))
    return rows


def is_production_application(application):
    """Root platform Application, version-2 prod Applications, and version-1 Applications targeting apps."""
    name = application.get("metadata", {}).get("name", "")
    labels = application.get("metadata", {}).get("labels") or {}
    env = labels.get("swirl-cloud/environment")
    dest_ns = application.get("spec", {}).get("destination", {}).get("namespace", "")
    if name == "swirl-cloud":
        return True
    if env is not None:
        return env == "prod"
    return dest_ns == "apps"


def argocd_changes(since):
    applications = json.loads(run("kubectl", "--request-timeout=30s", "-n", "infra", "get", "applications.argoproj.io", "-o", "json"))
    rows = []
    for application in applications["items"]:
        if not is_production_application(application):
            continue
        name = application["metadata"]["name"]
        history = application.get("status", {}).get("history") or []
        rows += application_syncs(name, history, since)
    return rows


def installer_changes(since):
    try:
        names = run("sudo", "-n", "find", str(RUNS), "-maxdepth", "1", "-name", "*.jsonl").split()
    except RuntimeError:
        return []
    rows = []
    for path in sorted(names):
        events = [json.loads(line) for line in run("sudo", "-n", "cat", "--", path).splitlines() if line.startswith("{")]
        start = next((event for event in events if event.get("event") == "start"), None)
        if not start or when(start["at"]) < since:
            continue
        finish = next((event for event in events if event.get("event") == "finish"), {})
        rows.append(entry(start["at"], f"Installer run ({start.get('mode', 'install')}) on {start.get('host', '')}",
                          start.get("user", ""), "", start.get("revision", ""), finish.get("result", "no finish recorded"),
                          "rerun ./install.sh at the previous revision", "installer"))
    return rows


def grant_changes(since):
    script = ES_CURL + ('es_curl -sS -H "Content-Type: application/json" --data-binary @- '
              '"localhost:9200/access-grants/_search?ignore_unavailable=true"')
    body = {"size": 500, "sort": [{"granted_at": "asc"}], "query": {"range": {"granted_at": {"gte": since.isoformat()}}}}
    response = json.loads(run("kubectl", "--request-timeout=60s", "-n", "infra", "exec", "-i", "deploy/elasticsearch", "--",
                              "sh", "-c", script, stdin=json.dumps(body)))
    def change(grant):
        kind = grant.get("kind") or "admin"
        what = {"admin": "Administrator access", "role": f"Role {grant.get('group', '')}", "guest": "Guest account end date"}.get(kind, f"Access grant ({kind})")
        option = {"admin": "", "role": f" --group {grant.get('group', '')}", "guest": " --guest"}.get(kind, "")
        return what, f"./install.sh --admin-access revoke --user {grant['user']}{option}"
    rows = []
    for hit in response.get("hits", {}).get("hits", []):
        grant = hit["_source"]
        what, way_back = change(grant)
        rows.append(entry(grant["granted_at"], f"{what} for {grant['user']}: {grant.get('reason', '')}",
                          grant.get("requested_by", ""), grant.get("approved_by", ""), "", grant.get("state", ""), way_back, "grants"))
    return rows


def collect(since):
    rows, errors = [], []
    for name, source in (("Git", git_changes), ("Argo CD", argocd_changes), ("Installer runs", installer_changes),
                         ("Administrator grants", grant_changes)):
        try:
            rows += source(since)
        except (RuntimeError, ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
            errors.append(f"{name}: {error}")
    return sorted(rows, key=lambda row: row["at"]), errors


def _escape_md_cell(text):
    return str(text).replace("|", "/").replace("\r", " ").replace("\n", " ").replace("`", "'")


def render(rows, errors, since):
    lines = [f"# Change records since {since:%Y-%m-%d}", "",
             f"{len(rows)} change(s); {sum(not row['approved_by'] for row in rows)} without a recorded approver (review them).", "",
             "| Time (UTC) | Change | Who | Approved by | Revision | Result | Way back |", "|---|---|---|---|---|---|---|"]
    lines += [f"| {row['at'].replace('T', ' ')[:16]} | {_escape_md_cell(row['change'])} | {_escape_md_cell(row['who'])} | "
              f"{_escape_md_cell(row['approved_by']) or '**none recorded**'} | {row['revision']} | {_escape_md_cell(row['result'])} | `{_escape_md_cell(row['way_back'])}` |"
              for row in rows]
    if errors:
        lines += ["", "## Not collected", ""] + [f"- {error}" for error in errors]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--since", help="ISO date; default 30 days ago")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = parser.parse_args(argv)
    try:
        since = when(args.since) if args.since else datetime.now(timezone.utc) - timedelta(days=30)
    except ValueError as error:
        parser.error(f"invalid --since date {args.since!r}: {error}")
    rows, errors = collect(since)
    print(json.dumps({"since": since.isoformat(), "changes": rows, "errors": errors}, indent=2) if args.format == "json"
          else render(rows, errors, since), end="" if args.format == "markdown" else "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
