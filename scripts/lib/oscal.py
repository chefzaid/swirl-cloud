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


PLATFORM_COMPONENTS = (
    ("k3s", "software", "K3s Kubernetes Control Plane", "Hardened bare-metal Kubernetes control plane with audit logging, OIDC, and PSS admission."),
    ("traefik", "software", "Traefik Edge Gateway", "TLS edge reverse proxy, ForwardAuth enforcement, rate limiting, and security headers."),
    ("keycloak", "software", "Keycloak Identity Provider", "Central OIDC/SAML SSO with role-based access groups and MFA."),
    ("vault", "software", "HashiCorp Vault / OpenBao Secrets Engine", "Encrypted secret storage, ExternalSecrets sync, and transit encryption."),
    ("postgres", "software", "PostgreSQL / CloudNativePG", "Transactional platform and application relational datastore with WAL/base backups."),
    ("prometheus", "software", "Prometheus & Alertmanager", "Continuous compliance control-proof evaluation, SLOs, and standing alerts."),
    ("longhorn", "software", "Longhorn Distributed Block Storage", "Replicated volumes with encrypted off-node backup gateway."),
)


def _build_ssp_components_and_requirements(controls):
    comp_uuids = {}
    components = []
    for cid, ctype, title, desc in PLATFORM_COMPONENTS:
        cu = stable_uuid("component", cid)
        comp_uuids[cid] = cu
        components.append({
            "uuid": cu,
            "type": ctype,
            "title": title,
            "description": desc,
            "status": {"state": "operational"},
        })

    implemented = []
    for control in controls.get("controls") or []:
        cid = control["id"]
        checks = control.get("checks") or []
        by_comp = [{
            "component-uuid": comp_uuids["prometheus" if checks else "k3s"],
            "uuid": stable_uuid("by-component", cid, "primary"),
            "description": control.get("objective", cid),
            "implementation-status": {"state": "implemented" if checks else "planned"},
        }]
        implemented.append({
            "uuid": stable_uuid("implemented-requirement", cid),
            "control-id": cid,
            "by-components": by_comp,
        })
    return components, implemented


def system_security_plan(controls, generated, version, platform=None):
    """Build a NIST OSCAL 1.2.3 System Security Plan (SSP) describing the installation and controls."""
    platform = platform or {}
    revision = str(platform.get("revision", version))
    components, implemented = _build_ssp_components_and_requirements(controls)

    return {
        "system-security-plan": {
            "uuid": stable_uuid("ssp", version),
            "metadata": metadata("Swirl Cloud System Security Plan", generated, version),
            "import-profile": {"href": "catalog.json"},
            "system-characteristics": {
                "system-ids": [{"identifier-type": "https://ietf.org/rfc/rfc4122", "id": stable_uuid("system", "swirl-cloud")}],
                "system-name": "Swirl Cloud Sovereign Platform",
                "description": f"Sovereign bare-metal K3s company cloud and compliance platform (revision {revision}).",
                "security-sensitivity-level": "moderate",
                "system-information": {
                    "information-types": [{
                        "uuid": stable_uuid("info-type", "platform-operations"),
                        "title": "Platform Infrastructure and Compliance Evidence",
                        "description": "Declarative infrastructure state, identity, and continuous compliance telemetry.",
                        "confidentiality-impact": {"base": "fips-199-moderate"},
                        "integrity-impact": {"base": "fips-199-moderate"},
                        "availability-impact": {"base": "fips-199-moderate"},
                    }],
                },
                "security-impact-level": {
                    "security-objective-confidentiality": "moderate",
                    "security-objective-integrity": "moderate",
                    "security-objective-availability": "moderate",
                },
                "status": {"state": "operational"},
                "authorization-boundary": {
                    "description": "Bare-metal Kubernetes nodes, encrypted storage, Vault secrets boundary, and edge gateway.",
                },
            },
            "system-implementation": {
                "users": [{
                    "uuid": stable_uuid("user", "platform-admin"),
                    "title": "Platform Administrator",
                    "role-ids": ["platform-admin"],
                }],
                "components": components,
            },
            "control-implementation": {
                "description": "Automated Prometheus control checks and periodic operator duties mapped across 8 regulatory frameworks.",
                "implemented-requirements": implemented,
            },
        }
    }


CONNECTOR_TARGETS = frozenset({"vanta", "drata", "copla"})


def connector_payload(results, generated, target="vanta", platform=None):
    """Format live compliance control results for Vanta, Drata, or Copla custom-evidence APIs."""
    tgt = str(target or "vanta").strip().lower()
    if tgt not in CONNECTOR_TARGETS:
        raise ValueError(f"Unsupported connector target {tgt!r}; choose from {sorted(CONNECTOR_TARGETS)}")
    ts = timestamp(generated)
    platform = platform or {}
    records = []
    for item in results:
        status = item.get("status", "NO EVIDENCE")
        passed = status in ("PASS", "ATTESTED")
        if tgt == "vanta":
            records.append({
                "uniqueId": f"swirl-cloud:{item['id']}",
                "displayName": item.get("title", item["id"]),
                "status": "PASSING" if passed else "FAILING",
                "lastEvaluatedAt": ts,
                "checksTotal": len(item.get("checks") or []),
                "checksPassing": sum(1 for c in (item.get("checks") or []) if c.get("status") == "PASS"),
            })
        elif tgt == "drata":
            records.append({
                "externalId": f"swirl-cloud-{item['id']}",
                "controlName": item.get("title", item["id"]),
                "compliant": passed,
                "collectedAt": ts,
                "evidenceSummary": f"status={status}; checks={len(item.get('checks') or [])}",
            })
        else:  # copla (EU NIS2/DORA)
            records.append({
                "control_ref": item["id"],
                "title": item.get("title", item["id"]),
                "state": "compliant" if passed else "non_compliant",
                "observed_at": ts,
                "proof_mode": "automated" if (item.get("checks") or []) else "manual",
            })
    return {
        "connector": tgt,
        "schema_version": "1.0",
        "generated_at": ts,
        "platform_revision": str(platform.get("revision", "live")),
        "total_controls": len(records),
        "passing_controls": sum(1 for item in results if item.get("status") in ("PASS", "ATTESTED")),
        "records": records,
    }
