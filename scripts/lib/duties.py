"""Control calendar (config/control-calendar.yaml): periodic duties, when each was
last done, and which are overdue. Completions live in the ConfigMap
infra/swirl-cloud-duties as {id: {"done": ISO time, "by": who, "note": text}}, so
the status report and the evidence pack read them without root. That entry is
mutable; each completion is also written to the host journal (tag
swirl-cloud-duty), which journald stamps with the login of the person signed in
(_AUDIT_LOGINUID, which `sudo` and $USER cannot change), and which the nightly
audit seal exports, signs and chains: the append-only record."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys

import yaml

ROOT = Path(__file__).resolve().parents[2]
CONFIGMAP = ("infra", "swirl-cloud-duties")


def catalog(path=ROOT / "config/control-calendar.yaml"):
    duties = yaml.safe_load(Path(path).read_text())["duties"]
    ids = [duty["id"] for duty in duties]
    if len(ids) != len(set(ids)):
        raise ValueError("control calendar: duplicate duty ids")
    return {duty["id"]: duty for duty in duties}


def kubectl(*args, stdin=None):
    kw = {"capture_output": True, "text": True, "timeout": 60}
    if stdin is not None:
        kw["input"] = stdin
    else:
        kw["stdin"] = subprocess.DEVNULL
    result = subprocess.run(["kubectl", "--request-timeout=20s", *args], **kw)
    if result.returncode:
        raise RuntimeError(result.stderr.strip().splitlines()[-1] if result.stderr.strip() else "kubectl failed")
    return result.stdout


def recorded():
    """Completions by duty id; an empty map when nothing was recorded yet."""
    namespace, name = CONFIGMAP
    text = kubectl("-n", namespace, "get", "configmap", name, "--ignore-not-found", "-o", "jsonpath={.data.completions}")
    return json.loads(text) if text.strip() else {}


def record(duty, note="", by=None, when=None):
    """Mark a duty done now; the ConfigMap is created on first use."""
    if duty not in catalog():
        raise ValueError(f"unknown duty {duty!r}; see config/control-calendar.yaml")
    completions = recorded()
    completions[duty] = {"done": (when or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "by": by or os.environ.get("SUDO_USER") or os.environ.get("USER") or "unknown", "note": note[:300]}
    publish(completions)
    journal(duty, completions[duty])
    return completions[duty]


def journal(duty, entry):
    """The append-only copy of a completion, in the host journal; a host without
    logger (a pod) only says so."""
    message = json.dumps({"duty": duty, **entry}, sort_keys=True)
    try:
        result = subprocess.run(["logger", "--tag", "swirl-cloud-duty", "--priority", "auth.notice", "--", message],
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as error:
        result = None
        reason = str(error)
    else:
        reason = result.stderr.strip()
    if result is None or result.returncode:
        print(f"[WARN] {duty} is recorded in the ConfigMap only: the host journal refused it ({reason or 'logger failed'})",
              file=sys.stderr)


def publish(completions, duties=None):
    """Write the completions and the catalog to the ConfigMap; the hourly platform
    report snapshot reads both (k8s/platform/platform-reports.yaml)."""
    duties = duties or catalog()
    namespace, name = CONFIGMAP
    published = [{key: duty.get(key) for key in ("id", "name", "every_days", "evidence")} for duty in duties.values()]
    manifest = {"apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": name, "namespace": namespace, "labels": {"app.kubernetes.io/part-of": "swirl-cloud"}},
                "data": {"completions": json.dumps(completions, sort_keys=True), "catalog": json.dumps(published, sort_keys=True)}}
    kubectl("apply", "-f", "-", stdin=json.dumps(manifest))


def publish_catalog(duties=None):
    """Sync only the duty catalog to the ConfigMap without ever overwriting recorded completions."""
    duties = duties or catalog()
    namespace, name = CONFIGMAP
    published = [{key: duty.get(key) for key in ("id", "name", "every_days", "evidence")} for duty in duties.values()]
    existing = kubectl("-n", namespace, "get", "configmap", name, "--ignore-not-found", "-o", "name").strip()
    if existing:
        patch = {"data": {"catalog": json.dumps(published, sort_keys=True)}}
        kubectl("-n", namespace, "patch", "configmap", name, "--type=merge", "-p", json.dumps(patch))
    else:
        publish({}, duties)


def days_overdue(due, now):
    """None until due, then the days past it; -1 when never done."""
    if not due:
        return -1
    return None if due > now else (now - due).days


def status(duties, completions, now=None):
    """[(duty, last done or None, days overdue or None)]: overdue when never done or past its period."""
    now = now or datetime.now(timezone.utc)
    rows = []
    for duty in duties.values():
        done = completions.get(duty["id"], {}).get("done")
        last = datetime.strptime(done, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) if done else None
        due = last + timedelta(days=duty["every_days"]) if last else None
        rows.append((duty, last, days_overdue(due, now)))
    return rows
