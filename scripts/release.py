#!/usr/bin/env python3
"""Platform releases: component inventory, SBOM, changelog and signed bundles.

  release.py inventory                      pinned images, charts and tools
  release.py sbom [--output FILE]           CycloneDX 1.5 JSON software bill of materials
  release.py changelog [--since REF]        commit subjects since a tag (default: the latest v* tag)
  release.py upgrade-notes [--since REF]    what an upgrade from a tag (default: the latest v* tag) involves
  release.py prepare VERSION                set the chart version and prepend CHANGELOG.md
  release.py notices                        THIRD_PARTY_NOTICES; fails when the licence register misses an SBOM entry
  release.py vex                            OpenVEX statements for the recorded vulnerability exceptions
  release.py support                        each component's maintainer and end of support; fails past end of life
  release.py versions                       each release's channel and end of support
  release.py bundle [--ref REF] [--output-dir DIR] [--sign-key KEY]
  release.py verify BUNDLE [--allowed-signers FILE --signer ID]

The platform version is the chart version in k8s/Chart.yaml; a release is the
annotated tag v<version> on that commit. A bundle holds the source archive of
the release, the SBOM, the image list, third-party notices from
config/third-party-licences.yaml, OpenVEX statements from
k8s/files/vulnerability-exceptions.yaml, release notes and a SHA256SUMS manifest,
optionally signed with an SSH key (ssh-keygen -Y sign), like evidence packs.

Releases have one channel, stable (owner's decision, 2026-11-29): a release is
supported until three months after the next release; the latest one until its
successor plus three months.
"""
import argparse
from calendar import monthrange
from datetime import date, datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import uuid

import yaml

ROOT = Path(__file__).resolve().parents[1]
SIGNATURE_NAMESPACE = "swirl-cloud-release"
IMAGE = re.compile(r"""image:\s*["']?([a-z0-9.-]+(?a::\d+)?/[^\s"'@]+@sha256:[a-f0-9]{64})""")
IMAGE_NAME = re.compile(r"""image:\s*\n\s+name:\s*["']?([a-z0-9.-]+(?a::\d+)?/[^\s"'@]+@sha256:[a-f0-9]{64})""")
SEMVER = re.compile(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\Z")
LICENCES = "config/third-party-licences.yaml"
PLATFORM_ENV = "config/platform.env"
EXCEPTIONS = "k8s/files/vulnerability-exceptions.yaml"
LICENCE_FIELDS = {"name", "licence", "source", "customer_use", "obligations", "maintainer", "jurisdiction",
                  "end_of_life", "support_source"}
# A date, or: supported with no end announced, only the latest release fixed, or not yet checked.
END_OF_LIFE = re.compile(r"\d{4}-\d{2}-\d{2}\Z|no-date\Z|latest-only\Z|unverified\Z")
_ISO_YEAR_RE = re.compile(r"\d{4}-")
_VER_SPLIT_RE = re.compile(r"[.-]")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
CHANNEL = "stable"
SUPPORT_MONTHS_AFTER_NEXT = 3
# SPDX identifiers joined by AND, OR or WITH; the character class covers LicenseRef-<id> too.
SPDX_EXPRESSION = re.compile(r"[A-Za-z0-9.+-]+(?: (?:AND|OR|WITH) [A-Za-z0-9.+-]+)*\Z")
CHART_DEFAULT_IMAGE = "(chart default image)"
SOURCE_PROPERTY = "swirl-cloud:source"
MANUAL_STEPS = "Manual steps"


def git(*args, **kwargs):
    kwargs.setdefault("timeout", 60)
    kwargs.setdefault("stdin", subprocess.DEVNULL)
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, check=True, **kwargs).stdout


def files_at(ref):
    """Text of tracked files at a ref, or of the working tree when ref is None (new files
    not yet committed included, so validation sees an image before its first commit)."""
    listing = (git("ls-tree", "-r", "--name-only", ref) if ref else
               git("ls-files", "--cached", "--others", "--exclude-standard"))
    paths = [p for p in sorted(set(listing.splitlines()))
             if p.endswith((".yaml", ".yml", ".env")) and not p.startswith("k8s/charts/")
             and (ref or (ROOT / p).is_file())]
    for path in paths:
        yield path, (git("show", f"{ref}:{path}") if ref else (ROOT / path).read_text())


def split_image(reference):
    name, digest = reference.split("@", 1)
    tag = ""
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = name.rsplit(":", 1)
    return name, tag, digest


def values_images(data, path, source, found):
    """Images in Helm values written as registry/repository/tag/digest fields."""
    if isinstance(data, dict):
        tag = str(data.get("tag", ""))
        digest = str(data.get("digest", ""))
        if "@sha256:" in tag:
            tag, digest = tag.split("@", 1)
        if digest.startswith("sha256:") and ("repository" in data or tag or (path and path[-1] == "image")):
            repository = str(data.get("repository", ""))
            registry = str(data.get("registry", ""))
            chart = Path(source).stem.removesuffix("-values")
            name = "/".join(part for part in (registry, repository) if part) or f"{chart} chart {'.'.join(path) or 'image'} {CHART_DEFAULT_IMAGE}"
            found[(name, digest)] = {"name": name, "version": tag, "digest": digest, "source": source}
        for key, value in data.items():
            values_images(value, path + [str(key)], source, found)
    elif isinstance(data, list):
        for item in data:
            values_images(item, path, source, found)


def file_images(path, text, images):
    """Images of one file, on image lines, multiline CI image.name blocks, or Helm values fields."""
    for pattern in (IMAGE, IMAGE_NAME):
        for reference in pattern.findall(text):
            name, tag, digest = split_image(reference)
            images.setdefault((name, digest), {"name": name, "version": tag, "digest": digest, "source": path})
    if path.endswith((".yaml", ".yml")) and (path.startswith("config/") or path == "k8s/values.yaml"):
        try:
            for document in yaml.safe_load_all(text):
                values_images(document, [], path, images)
        except yaml.YAMLError:
            pass


def env_settings(text):
    return {key: value for key, sep, value in (line.partition("=") for line in text.splitlines())
            if sep and not key.startswith("#")}


def inventory(ref=None):
    images = {}
    platform = {}
    for path, text in files_at(ref):
        file_images(path, text, images)
        if path == PLATFORM_ENV:
            platform = env_settings(text)
    # The Argo CD image is pinned beside its chart version rather than on an image line.
    argocd = platform.get("DEFAULT_ARGOCD_IMAGE_TAG", "")
    if "@sha256:" in argocd:
        tag, digest = argocd.split("@", 1)
        images.setdefault(("quay.io/argoproj/argocd", digest), {"name": "quay.io/argoproj/argocd", "version": tag,
                                                                 "digest": digest, "source": PLATFORM_ENV})
    chart = yaml.safe_load(git("show", f"{ref}:k8s/Chart.yaml") if ref else (ROOT / "k8s/Chart.yaml").read_text())
    charts = [{"name": d["name"], "version": d["version"], "source": d.get("repository", "")} for d in chart.get("dependencies", [])]
    charts += [{"name": key.removeprefix("DEFAULT_").removesuffix("_CHART_VERSION").lower().replace("_", "-"),
                "version": value, "source": PLATFORM_ENV}
               for key, value in platform.items() if key.endswith("_CHART_VERSION")]
    tools = [{"name": "k3s", "version": platform.get("DEFAULT_K3S_INSTALL_VERSION", "")},
             {"name": "helm", "version": platform.get("DEFAULT_HELM_VERSION", ""),
              "hashes": {"linux-amd64": platform.get("DEFAULT_HELM_LINUX_AMD64_SHA256", ""),
                         "linux-arm64": platform.get("DEFAULT_HELM_LINUX_ARM64_SHA256", "")}}]
    return {"version": chart["version"], "images": sorted(images.values(), key=lambda i: (i["name"], i["version"])),
            "charts": sorted(charts, key=lambda c: c["name"]), "tools": tools}


def purl(image):
    name = image["name"]
    registry, _, repository = name.partition("/") if "." in name.split("/")[0] else ("docker.io", "", name)
    return f"pkg:oci/{repository.rsplit('/', 1)[-1]}@{image['digest'].replace(':', '%3A')}?repository_url={registry}/{repository}" + (
        f"&tag={image['version']}" if image["version"] else "")


def sbom(items, timestamp):
    components = [{"type": "container", "name": i["name"], "version": i["version"] or i["digest"],
                   "hashes": [{"alg": "SHA-256", "content": i["digest"].split(":", 1)[1]}], "purl": purl(i),
                   "properties": [{"name": SOURCE_PROPERTY, "value": i["source"]}]} for i in items["images"]
                  if not i["name"].endswith(CHART_DEFAULT_IMAGE)]
    components += [{"type": "application", "name": i["name"], "version": i["version"] or i["digest"],
                    "hashes": [{"alg": "SHA-256", "content": i["digest"].split(":", 1)[1]}],
                    "properties": [{"name": SOURCE_PROPERTY, "value": i["source"]}]} for i in items["images"]
                   if i["name"].endswith(CHART_DEFAULT_IMAGE)]
    components += [{"type": "application", "name": f"helm-chart:{c['name']}", "version": c["version"],
                    "properties": [{"name": SOURCE_PROPERTY, "value": c["source"]}]} for c in items["charts"]]
    components += [{"type": "application", "name": t["name"], "version": t["version"],
                    **({"hashes": [{"alg": "SHA-256", "content": h} for h in t["hashes"].values() if h]} if t.get("hashes") else {})}
                   for t in items["tools"]]
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": timestamp, "component": {"type": "application", "name": "swirl-cloud",
                                                               "version": items["version"]}},
            "components": components}


def component_names(items):
    """The component names sbom() writes, in its order, each once."""
    chart_default = [i["name"] for i in items["images"] if i["name"].endswith(CHART_DEFAULT_IMAGE)]
    pinned = [i["name"] for i in items["images"] if not i["name"].endswith(CHART_DEFAULT_IMAGE)]
    return list(dict.fromkeys(pinned + chart_default + [f"helm-chart:{c['name']}" for c in items["charts"]]
                              + [t["name"] for t in items["tools"]]))


def record_problem(name, record, records):
    """What is wrong with one register record, or None."""
    if name in records:
        return f"{name}: recorded twice"
    if not name or not LICENCE_FIELDS <= set(record) or not set(record) <= LICENCE_FIELDS | {"notes"}:
        return f"{name or record}: needs exactly {', '.join(sorted(LICENCE_FIELDS))} and optional notes"
    if not SPDX_EXPRESSION.match(str(record["licence"])) or record["customer_use"] not in ("allowed", "decision-needed") \
            or not str(record["source"]).startswith("https://") or not str(record["obligations"]).strip():
        return (f"{name}: licence must be an SPDX expression, customer_use allowed or decision-needed, "
                "source an https URL and obligations non-empty")
    eol = record["end_of_life"]
    eol_valid = isinstance(eol, str) and bool(END_OF_LIFE.match(eol))
    if eol_valid and _ISO_YEAR_RE.match(eol):
        try:
            date.fromisoformat(eol)
        except ValueError:
            eol_valid = False
    if not eol_valid or not str(record["support_source"]).startswith("https://") \
            or not str(record["maintainer"]).strip() or not str(record["jurisdiction"]).strip():
        return (f"{name}: end_of_life must be a quoted date, no-date, latest-only or unverified, "
                "support_source an https URL, and maintainer and jurisdiction non-empty")
    return None


def licence_register(items, text):
    """Register records in SBOM order; raises SystemExit listing every SBOM entry
    without a valid record and every record without an SBOM entry."""
    records, problems = {}, []
    for record in (yaml.safe_load(text) or {}).get("components") or []:
        name = record.get("name") if isinstance(record, dict) else None
        problem = record_problem(name, record, records)
        if problem:
            problems.append(problem)
        if name:
            records[name] = record
    names = component_names(items)
    problems += [f"{name}: in the SBOM but not in {LICENCES}" for name in names if name not in records]
    problems += [f"{name}: in {LICENCES} but not in the SBOM" for name in records if name not in names]
    if problems:
        raise SystemExit("Licence register:\n  " + "\n  ".join(problems))
    return [records[name] for name in names]


def past_end_of_life(records, day):
    """Records whose release stopped receiving fixes before day (YYYY-MM-DD)."""
    return [record for record in records if _ISO_YEAR_RE.match(record["end_of_life"]) and record["end_of_life"] < day]


def support(items, text, day):
    records = sorted(licence_register(items, text), key=lambda record: (not _ISO_YEAR_RE.match(record["end_of_life"]),
                                                                         record["end_of_life"], record["name"]))
    lines = [f"{record['end_of_life']:<12} {record['name']} ({record['maintainer']}, {record['jurisdiction']})"
             for record in records]
    past = past_end_of_life(records, day)
    lines += [f"PAST END OF LIFE on {day}: {record['name']} ({record['end_of_life']}, {record['support_source']})"
              for record in past]
    return "\n".join(lines) + "\n", not past


def notices(items, text):
    versions = {i["name"]: i["version"] or i["digest"] for i in items["images"]}
    versions.update({f"helm-chart:{c['name']}": c["version"] for c in items["charts"]})
    versions.update({t["name"]: t["version"] for t in items["tools"]})
    lines = [f"Swirl Cloud {items['version']} - third-party notices", "",
             "Swirl Cloud deploys the components below; each stays under its own licence. Container",
             "images also carry their base distribution's packages under those packages' licences,",
             "and copies of an image include them. Component source and full licence texts are at",
             "the source address of each entry.", ""]
    for record in licence_register(items, text):
        lines += [f"{record['name']} {versions[record['name']]}", f"  Licence: {record['licence']}",
                  f"  Source: {record['source']}", f"  Obligations: {record['obligations']}"]
        if record.get("notes"):
            lines.append(f"  Notes: {record['notes']}")
        lines.append("")
    return "\n".join(lines)


def chart_image_product(entry, charts):
    """The product of an exception for a chart's default image (chart: <name>@<version>): the chart at the
    version the release pins, with the image as its subcomponent; none once the release pins another version."""
    name, _, version = entry["chart"].partition("@")
    if not any(c["name"] == name and c["version"] == version for c in charts):
        return []
    # The exception names the repository without its registry, as Trivy reports it; within the chart the
    # image's name is unambiguous.
    return [{"@id": f"helm-chart:{name}@{version}", "subcomponents": [{"@id": f"pkg:oci/{entry['image'].rsplit('/', 1)[-1]}"}]}]


def vex(items, text, timestamp):
    """OpenVEX 0.2.0 statements for the exceptions still valid at the release time, one per image and finding;
    an exception for an image the release does not ship stops the build, since it would describe nothing, and
    so does one for a chart's default image once the release pins another chart version (triage it again)."""
    day = timestamp[:10]
    images = [i for i in items["images"] if not i["name"].endswith(CHART_DEFAULT_IMAGE)]
    statements, stale = [], []
    for entry in (yaml.safe_load(text) or {}).get("exceptions") or []:
        if entry["expires"] < day:
            continue
        products = (chart_image_product(entry, items["charts"]) if entry.get("chart") else
                    [{"@id": purl(i)} for i in images if i["name"] == entry["image"] or i["name"].endswith("/" + entry["image"])])
        if not products:
            stale.append(f"{entry['image']} {entry['vulnerability']}" + (f" (chart {entry['chart']})" if entry.get("chart") else ""))
            continue
        statement = {"vulnerability": {"name": entry["vulnerability"]}, "products": products, "status": entry["status"],
                     "timestamp": f"{entry['triaged']}T00:00:00Z"}
        if entry["status"] == "not_affected":
            statement.update(justification=entry["justification"], impact_statement=entry["reason"])
        else:
            statement["action_statement"] = f"{entry['reason']} Accepted until {entry['expires']}."
        statements.append(statement)
    if stale:
        raise SystemExit(f"{EXCEPTIONS}: exceptions for images the release does not ship:\n  " + "\n  ".join(stale))
    return {"@context": "https://openvex.dev/ns/v0.2.0", "@id": f"urn:uuid:{uuid.uuid4()}",
            "author": "Swirl Cloud platform team", "timestamp": timestamp, "version": 1, "statements": statements}


def add_months(day, months):
    """The same day `months` later, or the month's last day when it has fewer."""
    month = day.month - 1 + months
    year, month = day.year + month // 12, month % 12 + 1
    return day.replace(year=year, month=month, day=min(day.day, monthrange(year, month)[1]))


def support_periods(releases):
    """releases: [(version, release date)] in any order. Each release with its
    end of support: three months after the next release, None while it is the latest."""
    ordered = sorted(releases, key=lambda r: (r[1], [int(p) if p.isdigit() else p for p in _VER_SPLIT_RE.split(r[0])]))
    return [{"version": version, "released": released.isoformat(), "channel": CHANNEL,
             "end_of_support": add_months(ordered[i + 1][1], SUPPORT_MONTHS_AFTER_NEXT).isoformat()
             if i + 1 < len(ordered) else None}
            for i, (version, released) in enumerate(ordered)]


def tagged_releases():
    rows = git("for-each-ref", "refs/tags/v*", "--format=%(refname:short) %(creatordate:short)").split("\n")
    return [(tag[1:], date.fromisoformat(day)) for tag, _, day in (row.partition(" ") for row in rows if row.strip())
            if SEMVER.match(tag[1:])]


def support_text(period):
    if period["end_of_support"]:
        return f"supported until {period['end_of_support']}"
    return f"supported until {SUPPORT_MONTHS_AFTER_NEXT} months after the next release"


def latest_tag(before=None):
    tags = git("tag", "--list", "v*", "--sort=-v:refname", *(["--merged", before] if before else [])).split()
    return tags[0] if tags else None


def changelog(since, until="HEAD"):
    revisions = f"{since}..{until}" if since else until
    subjects = git("log", "--no-merges", "--format=%s", revisions).splitlines()
    return [s for s in subjects if not s.startswith(("Record ", "Merge "))] or ["No changes."]


# Components whose updates need a check before or after the new version runs
# (docs/operations.md#image-updates), by image name.
CHECKED_UPDATES = {"docker.io/library/postgres": "PostgreSQL", "ghcr.io/cloudnative-pg/postgresql": "PostgreSQL",
                   "docker.io/hashicorp/vault": "Vault", "docker.io/gitlab/gitlab-ce": "GitLab",
                   "quay.io/keycloak/keycloak": "Keycloak", "docker.io/library/sonarqube": "SonarQube",
                   "docker.io/library/mongo": "MongoDB", "docker.io/apache/kafka": "Kafka"}
UPGRADE_NOTES_DIR = "docs/upgrade-notes"


def platform_settings(ref):
    try:
        text = git("show", f"{ref}:{PLATFORM_ENV}") if ref else (ROOT / PLATFORM_ENV).read_text()
    except subprocess.CalledProcessError:
        return {}
    return env_settings(text)


def tool_notes(old, new):
    tools = {t["name"]: t["version"] for t in old["tools"]}
    notes = []
    for tool in new["tools"]:
        if tools.get(tool["name"]) != tool["version"] and tool["name"] == "k3s":
            notes.append(f"K3s {tools.get('k3s') or 'unknown'} → {tool['version']}: upgrade the nodes one at a time, one "
                         "Kubernetes minor at a time ([image updates](docs/operations.md#image-updates)).")
        elif tools.get(tool["name"]) != tool["version"]:
            notes.append(f"{tool['name']} {tools.get(tool['name']) or 'unknown'} → {tool['version']} on the control plane.")
    return notes


def image_notes(old, new):
    versions = {}
    for image in old["images"]:
        versions.setdefault(image["name"], set()).add(image["version"])
    updated = []
    for image in new["images"]:
        previous = versions.get(image["name"], set())
        if image["version"] and previous and image["version"] not in previous:
            checked = CHECKED_UPDATES.get(image["name"], "")
            updated.append(f"{image['name']} {' / '.join(sorted(v for v in previous if v)) or '-'} → {image['version']}"
                           + (f" (check {checked} first: [image updates](docs/operations.md#image-updates))" if checked else ""))
    if not updated:
        return []
    return ["Images, applied by Argo CD on its next sync: " + "; ".join(sorted(set(updated))) + "."]


def upgrade_notes(since, until=None):
    """What upgrading from the release `since` to `until` (the working tree when None)
    involves: the deployment contract, K3s, the installer's charts, changed images
    and the release's own notes (docs/upgrade-notes/<version>.md)."""
    new = inventory(until)
    if not since:
        return ["First release: install it with `./install.sh` ([deployment](docs/deployment.md))."]
    old = inventory(since)
    before, after = platform_settings(since), platform_settings(until)
    notes = []
    contract = (before.get("PLATFORM_CONTRACT_VERSION"), after.get("PLATFORM_CONTRACT_VERSION"))
    if contract[0] != contract[1]:
        notes.append(f"The deployment contract changes from {contract[0]} to {contract[1]}: run this release's "
                     "`./install.sh` (or `ansible/deploy.yml`) on the bootstrap control plane; earlier playbooks refuse it.")
    notes += tool_notes(old, new)
    charts = {c["name"]: c["version"] for c in old["charts"] if c["source"] == PLATFORM_ENV}
    changed = [f"{c['name']} {charts.get(c['name'], 'new')} → {c['version']}" for c in new["charts"]
               if c["source"] == PLATFORM_ENV and charts.get(c["name"]) != c["version"]]
    if changed:
        notes.append("Charts the installer manages: " + ", ".join(changed) + "; rerun `./install.sh`, which upgrades "
                     "them (Argo CD does not).")
    notes += image_notes(old, new)
    try:
        manual = (git("show", f"{until}:{UPGRADE_NOTES_DIR}/{new['version']}.md") if until else
                  (ROOT / UPGRADE_NOTES_DIR / f"{new['version']}.md").read_text())
    except (subprocess.CalledProcessError, FileNotFoundError):
        manual = ""
    if manual.strip():
        notes.append(f"{MANUAL_STEPS} for this release:\n\n" + manual.strip())
    return notes or ["No component, contract or K3s change: Argo CD applies the release on its next sync."]


def note_lines(notes):
    """Upgrade notes as list items; the manual steps keep their own paragraphs."""
    return [f"- {note}" if not note.startswith(MANUAL_STEPS) else note for note in notes]


def write_file(path, content):
    if Path(path).is_symlink():
        raise SystemExit(f"Refusing to write release artifact through symlink: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o644)
    with os.fdopen(descriptor, "wb" if isinstance(content, bytes) else "w") as handle:
        handle.write(content)


def _prepare_bundle_metadata(ref):
    commit = git("rev-parse", f"{ref}^{{commit}}").strip()
    items = inventory(ref)
    try:
        register = git("show", f"{commit}:{LICENCES}")
    except subprocess.CalledProcessError:
        raise SystemExit(f"{ref} has no {LICENCES}; bundles need the licence register") from None
    third_party = notices(items, register)
    committed = datetime.fromtimestamp(int(git("show", "-s", "--format=%ct", commit)), timezone.utc)
    day = committed.date().isoformat()
    past = past_end_of_life(licence_register(items, register), day)
    if past:
        raise SystemExit(f"Components past end of life on {day}, the release date; update them first: "
                         + ", ".join(f"{record['name']} ({record['end_of_life']})" for record in past))
    try:
        exceptions = git("show", f"{commit}:{EXCEPTIONS}")
    except subprocess.CalledProcessError:
        exceptions = ""
    return commit, items, third_party, committed, exceptions


def bundle(ref, output_dir, sign_key):
    # An annotated tag names a tag object; the bundle is of the commit it points to.
    commit, items, third_party, committed, exceptions = _prepare_bundle_metadata(ref)
    version = items["version"]
    timestamp = committed.isoformat()
    vex_document = json.dumps(vex(items, exceptions, timestamp), indent=2)
    previous = latest_tag(f"{commit}^") if git("rev-list", "--count", commit).strip() != "1" else None
    name = f"swirl-cloud-{version}"
    if output_dir.is_symlink():
        raise SystemExit(f"Refusing to write release bundle through symlinked directory: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)
    target = output_dir / name
    if target.exists():
        raise SystemExit(f"{target} already exists")
    target.mkdir()
    archive = subprocess.run(["git", "-C", str(ROOT), "archive", "--format=tar.gz", f"--prefix={name}/", commit],
                             capture_output=True, check=True, stdin=subprocess.DEVNULL, timeout=120).stdout
    write_file(target / f"{name}-source.tar.gz", archive)
    write_file(target / "THIRD_PARTY_NOTICES", third_party)
    write_file(target / "vex.openvex.json", vex_document)
    write_file(target / "sbom.cdx.json", json.dumps(sbom(items, timestamp), indent=2))
    write_file(target / "images.txt", "".join(f"{i['name']}{':' + i['version'] if i['version'] else ''}@{i['digest']}\n"
                                                 for i in items["images"]))
    notes = [f"# Swirl Cloud {version}", "", f"Commit `{commit}`, {timestamp}.", "",
             f"## Changes since {previous or 'the first commit'}", ""] + [f"- {s}" for s in changelog(previous, commit)]
    notes += ["", "## Upgrade notes", ""] + note_lines(upgrade_notes(previous, commit))
    notes += ["", "## Components", "", f"{len(items['images'])} pinned images, {len(items['charts'])} Helm charts, "
              + ", ".join(f"{t['name']} {t['version']}" for t in items["tools"]) + "; see `sbom.cdx.json` and `images.txt`."]
    released = committed.date()
    periods = support_periods([r for r in tagged_releases() if r[0] != version] + [(version, released)])
    support_policy = {"channel": CHANNEL, "policy": f"each release is supported until {SUPPORT_MONTHS_AFTER_NEXT} months "
                      "after the next release", "releases": periods}
    write_file(target / "support.json", json.dumps(support_policy, indent=2) + "\n")
    this = next(p for p in periods if p["version"] == version)
    notes += ["", "## Support", "", f"Channel `{CHANNEL}`, {support_text(this)}."]
    if previous and any(p["version"] == previous[1:] for p in periods):
        earlier = next(p for p in periods if p["version"] == previous[1:])
        notes.append(f"{previous[1:]} is {support_text(earlier)}.")
    write_file(target / "RELEASE-NOTES.md", "\n".join(notes) + "\n")
    files = sorted(p.name for p in target.iterdir())
    manifest = "".join(f"{hashlib.sha256((target / f).read_bytes()).hexdigest()}  {f}\n" for f in files)
    write_file(target / "SHA256SUMS", manifest)
    if sign_key:
        if str(sign_key).startswith("-"):
            raise SystemExit(f"Invalid --sign-key path {sign_key!r}")
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(sign_key), "-n", SIGNATURE_NAMESPACE,
                        str(target / "SHA256SUMS")], check=True, stdin=subprocess.DEVNULL, timeout=30)
    return target, hashlib.sha256(manifest.encode()).hexdigest()


def _parse_sha256sums(sums_path):
    listed = {}
    problems = []
    for raw_line in sums_path.read_text(encoding="utf-8").splitlines():
        if not raw_line.strip():
            continue
        if "  " not in raw_line:
            problems.append(f"malformed SHA256SUMS line: {raw_line!r}")
            continue
        digest, name = raw_line.split("  ", 1)
        if not _SHA256_RE.fullmatch(digest):
            problems.append(f"invalid sha256 digest for {name!r}")
            continue
        if (
            not name
            or "/" in name
            or "\\" in name
            or name in (".", "..", "SHA256SUMS", "SHA256SUMS.sig")
        ):
            problems.append(f"unsafe filename in SHA256SUMS: {name!r}")
            continue
        if name in listed:
            problems.append(f"duplicate entry in SHA256SUMS: {name}")
            continue
        listed[name] = digest
    if not listed and not problems:
        problems.append("SHA256SUMS is empty")
    return listed, problems


def _run_ssh_keygen_verify(manifest_path, signature, allowed_signers, signer):
    with manifest_path.open("rb") as manifest:
        try:
            result = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(allowed_signers), "-I", signer, "-n",
                                     SIGNATURE_NAMESPACE, "-s", str(signature)], stdin=manifest, capture_output=True,
                                    text=True, timeout=30)
        except subprocess.TimeoutExpired:
            print("FAIL: ssh-keygen signature verification timed out")
            return 1
    print(("PASS: " if result.returncode == 0 else "FAIL: ") + (result.stdout + result.stderr).strip())
    return result.returncode


def _verify_bundle_signature(path, allowed_signers, signer):
    signature = path / "SHA256SUMS.sig"
    if signature.is_symlink():
        print("FAIL: SHA256SUMS.sig must not be a symlink")
        return 1
    if not signature.exists():
        print("UNSIGNED: no SHA256SUMS.sig")
        return 1 if allowed_signers else 0
    if not allowed_signers:
        print("SIGNED: pass --allowed-signers FILE --signer ID to verify the signature")
        return 0
    if str(allowed_signers).startswith("-") or not str(signer or "").strip() or str(signer).startswith("-"):
        print("FAIL: invalid --allowed-signers or --signer argument")
        return 1
    return _run_ssh_keygen_verify(path / "SHA256SUMS", signature, allowed_signers, signer)


def verify(path, allowed_signers, signer):
    with tempfile.TemporaryDirectory() as directory:
        if path.is_file():
            with tarfile.open(path) as archive:
                archive.extractall(directory, filter="data")
            top_entries = list(Path(directory).iterdir())
            if len(top_entries) != 1 or not top_entries[0].is_dir() or top_entries[0].is_symlink():
                print("FAIL: release archive must contain a single top-level directory")
                return 1
            path = top_entries[0]
        sums_path = path / "SHA256SUMS"
        if sums_path.is_symlink() or not sums_path.is_file():
            print("FAIL: missing or invalid SHA256SUMS")
            return 1
        listed, problems = _parse_sha256sums(sums_path)
        present = {p.name for p in path.iterdir() if p.is_file() and not p.is_symlink()} - {"SHA256SUMS", "SHA256SUMS.sig"}
        unexpected = sorted(p.name for p in path.iterdir() if p.is_symlink() or not p.is_file())
        problems += [f"unexpected: {p}" for p in unexpected]
        problems += [f"unlisted: {p}" for p in sorted(present - set(listed))] + [f"missing: {p}" for p in sorted(set(listed) - present)]
        problems += [f"altered: {p}" for p in sorted(present & set(listed))
                     if not hmac.compare_digest(hashlib.sha256((path / p).read_bytes()).hexdigest(), listed[p])]
        if problems:
            print("FAIL: " + "; ".join(problems))
            return 1
        print(f"PASS: {len(listed)} files match SHA256SUMS ({path.name})")
        return _verify_bundle_signature(path, allowed_signers, signer)


def prepare(version):
    if not SEMVER.match(version):
        raise SystemExit("VERSION must be semantic, for example 2.1.0")
    chart_path = ROOT / "k8s/Chart.yaml"
    text = chart_path.read_text()
    text = re.sub(r"(?m)^version: .*$", f"version: {version}", text)
    text = re.sub(r'(?m)^appVersion: .*$', f'appVersion: "{version}"', text)
    chart_path.write_text(text)
    previous = latest_tag()
    entry = [f"## {version} ({datetime.now(timezone.utc):%Y-%m-%d})", ""] + [f"- {s}" for s in changelog(previous)] + [""]
    entry += ["### Upgrade notes", ""] + note_lines(upgrade_notes(previous)) + [""]
    changelog_path = ROOT / "CHANGELOG.md"
    existing = changelog_path.read_text() if changelog_path.exists() else "# Changelog\n\nPlatform releases; see docs/guides/releases.md.\n\n"
    head, _, rest = existing.partition("\n## ")
    changelog_path.write_text(head.rstrip("\n") + "\n\n" + "\n".join(entry) + ("\n## " + rest if rest else ""))
    print(f"Set version {version} in k8s/Chart.yaml and added it to CHANGELOG.md (changes since {previous or 'the first commit'}).\n"
          f"Review, then: git add k8s/Chart.yaml CHANGELOG.md && git commit -m 'Release {version}' && git tag -a v{version} -m 'Swirl Cloud {version}'")


def show_inventory():
    items = inventory()
    print(f"Swirl Cloud {items['version']}: {len(items['images'])} images, {len(items['charts'])} charts")
    for image in items["images"]:
        print(f"  image  {image['name']}:{image['version'] or '-'}@{image['digest'][:19]}...  ({image['source']})")
    for chart in items["charts"]:
        print(f"  chart  {chart['name']} {chart['version']}")
    for tool in items["tools"]:
        print(f"  tool   {tool['name']} {tool['version']}")


def write_sbom(output):
    document = json.dumps(sbom(inventory(), datetime.now(timezone.utc).replace(microsecond=0).isoformat()), indent=2)
    if output:
        write_file(output, document + "\n")
    else:
        print(document)


def check_support():
    report, current = support(inventory(), (ROOT / LICENCES).read_text(), datetime.now(timezone.utc).date().isoformat())
    print(report, end="")
    return 0 if current else 1


def show_versions():
    periods = support_periods(tagged_releases())
    if not periods:
        print("No release tagged yet.")
    for period in reversed(periods):
        print(f"{period['version']:<12} {period['released']}  {period['channel']}  {support_text(period)}")


def _build_release_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("inventory", "notices", "vex", "support", "versions"):
        commands.add_parser(name)
    commands.add_parser("sbom").add_argument("--output", type=Path)
    commands.add_parser("changelog").add_argument("--since")
    commands.add_parser("upgrade-notes").add_argument("--since")
    commands.add_parser("prepare").add_argument("version")
    bundle_parser = commands.add_parser("bundle")
    bundle_parser.add_argument("--ref", default="HEAD")
    bundle_parser.add_argument("--output-dir", type=Path, default=Path.cwd() / "dist")
    bundle_parser.add_argument("--sign-key", type=Path)
    verify_parser = commands.add_parser("verify")
    verify_parser.add_argument("bundle", type=Path)
    verify_parser.add_argument("--allowed-signers", type=Path)
    verify_parser.add_argument("--signer", default="release")
    return parser


def _cmd_bundle(args) -> int:
    target, digest = bundle(args.ref, args.output_dir, args.sign_key)
    print(f"{target}\nManifest SHA-256: {digest}{' (signed)' if args.sign_key else ''}")
    return 0


def main():
    args = _build_release_parser().parse_args()
    handlers = {
        "inventory": lambda: (show_inventory(), 0)[1],
        "sbom": lambda: (write_sbom(args.output), 0)[1],
        "notices": lambda: (print(notices(inventory(), (ROOT / LICENCES).read_text()), end=""), 0)[1],
        "vex": lambda: (print(json.dumps(vex(inventory(), (ROOT / EXCEPTIONS).read_text(), datetime.now(timezone.utc).replace(microsecond=0).isoformat()), indent=2)), 0)[1],
        "support": check_support,
        "versions": lambda: (show_versions(), 0)[1],
        "changelog": lambda: (print("\n".join(f"- {s}" for s in changelog(args.since or latest_tag()))), 0)[1],
        "upgrade-notes": lambda: (print("\n".join(note_lines(upgrade_notes(args.since or latest_tag())))), 0)[1],
        "prepare": lambda: (prepare(args.version), 0)[1],
        "bundle": lambda: _cmd_bundle(args),
        "verify": lambda: verify(args.bundle, args.allowed_signers, args.signer),
    }
    return handlers[args.command]()


if __name__ == "__main__":
    sys.exit(main())
