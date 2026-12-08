"""The control catalog and a compliance evaluation in OSCAL (NIST's Open Security
Controls Assessment Language, version 1.2.3), the open JSON format that audit and
compliance tools import (TODO §65): a catalog of the platform's controls with their
objectives, checks, manual evidence and framework mappings, and assessment results
with one finding per control and one observation per check. The evidence pack
carries both (scripts/compliance-report.py); tests/test-oscal.py validates them
against NIST's published schemas (tests/oscal/)."""
import uuid

OSCAL_VERSION = "1.2.3"
# Properties OSCAL does not define live in this namespace (a URN, so no web address
# is claimed for it).
NAMESPACE = "urn:swirl-cloud:oscal"
STATE = {"PASS": "satisfied", "ATTESTED": "satisfied", "FAIL": "not-satisfied", "NO EVIDENCE": "not-satisfied",
         "MANUAL": "not-satisfied"}


def stable_uuid(*parts):
    """A name-based UUID (version 5): the same control and time give the same id."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "swirl-cloud:" + ":".join(str(part) for part in parts)))


def timestamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def metadata(title, generated, version):
    return {"title": title, "last-modified": timestamp(generated), "version": str(version), "oscal-version": OSCAL_VERSION}


def catalog(controls, generated, version):
    """controls: the parsed k8s/files/compliance-controls.yaml."""
    resources = [{"uuid": stable_uuid("framework", key), "title": name,
                  "props": [{"name": "framework", "ns": NAMESPACE, "value": key}]}
                 for key, name in (controls.get("frameworks") or {}).items()]
    items = []
    for control in controls.get("controls") or []:
        parts = [{"id": f"{control['id']}_smt", "name": "statement", "prose": control["objective"]}]
        for check in control.get("checks", []):
            parts.append({"id": f"{control['id']}_chk.{check['id']}", "name": "assessment-method", "title": check["id"],
                          "props": [{"name": "method", "value": "TEST"},
                                    {"name": "proves", "ns": NAMESPACE, "value": check.get("proves", "control")}],
                          "prose": check["description"]})
        for number, evidence in enumerate(control.get("manual", []), start=1):
            parts.append({"id": f"{control['id']}_evd.{number}", "name": "guidance", "title": "Manual evidence",
                          "prose": evidence})
        for duty in control.get("duties", []):
            parts.append({"id": f"{control['id']}_dty.{duty}", "name": "guidance", "title": "Periodic duty",
                          "prose": f"Control-calendar duty {duty} (config/control-calendar.yaml), recorded with ./install.sh --duty done {duty}."})
        props = [{"name": "automated", "ns": NAMESPACE, "value": "true" if control.get("checks") else "false"}]
        for framework, requirements in control.get("frameworks", {}).items():
            props += [{"name": "requirement", "ns": NAMESPACE, "class": framework, "value": str(requirement)}
                      for requirement in requirements]
        items.append({"id": control["id"], "class": "platform", "title": control["title"], "props": props, "parts": parts})
    document = {"uuid": stable_uuid("catalog", version), "metadata": metadata("Swirl Cloud platform controls", generated, version)}
    # OSCAL lists hold at least one item: an empty one is left out.
    if items:
        document["controls"] = items
    if resources:
        document["back-matter"] = {"resources": resources}
    return {"catalog": document}


def assessment_results(results, generated, version, platform=None):
    """results: compliance-report.py's evaluate() output for one run."""
    platform = platform or {}
    findings, observations = [], []
    for result in results:
        observed = []
        for check in result["checks"]:
            observation = {"uuid": stable_uuid("observation", result["id"], check["id"], timestamp(generated)),
                           "title": check["id"], "description": check["description"],
                           "props": [{"name": "status", "ns": NAMESPACE, "value": check["status"]},
                                     {"name": "proves", "ns": NAMESPACE, "value": check.get("proves", "control")}],
                           "methods": ["TEST"], "types": ["control-objective"], "collected": timestamp(generated)}
            details = [detail for detail in check.get("details", []) if detail]
            if details:
                observation["remarks"] = "\n".join(details[:10])
            observations.append(observation)
            observed.append({"observation-uuid": observation["uuid"]})
        for duty in result.get("duties", []):
            observation = {"uuid": stable_uuid("observation", result["id"], "duty", duty["id"], timestamp(generated)),
                           "title": f"duty {duty['id']}", "description": f"Control-calendar duty {duty['id']}: {duty['status']}.",
                           "methods": ["EXAMINE"], "collected": timestamp(generated)}
            observations.append(observation)
            observed.append({"observation-uuid": observation["uuid"]})
        finding = {"uuid": stable_uuid("finding", result["id"], timestamp(generated)), "title": result["title"],
                   "description": f"{result['title']}: {result['status'].lower()} on {timestamp(generated)}.",
                   "props": [{"name": "status", "ns": NAMESPACE, "value": result["status"]}],
                   "target": {"type": "objective-id", "target-id": f"{result['id']}_smt",
                              "status": {"state": STATE.get(result["status"], "not-satisfied")}}}
        if observed:
            finding["related-observations"] = observed
        findings.append(finding)
    revision = platform.get("revision", "unknown")
    result = {"uuid": stable_uuid("result", timestamp(generated)), "title": "Platform compliance evaluation",
              "description": f"Every control of the catalog evaluated from the live platform (revision {revision}).",
              "start": timestamp(generated), "end": timestamp(generated),
              "reviewed-controls": {"control-selections": [{"include-all": {}}]}}
    # OSCAL lists hold at least one item: an empty one is left out.
    if observations:
        result["observations"] = observations
    if findings:
        result["findings"] = findings
    return {"assessment-results": {
        "uuid": stable_uuid("assessment-results", timestamp(generated)),
        "metadata": metadata("Swirl Cloud compliance assessment results", generated, version),
        # No assessment plan document exists: the catalog's checks are the plan.
        "import-ap": {"href": "catalog.json"},
        "results": [result]}}
