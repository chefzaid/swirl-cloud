#!/usr/bin/env python3
"""Daily seal of the platform's audit records (TODO §36, tamper-evident store).

  audit-seal.py seal [--day YYYY-MM-DD] [--sign-key PUBLIC_KEY] [--output-dir DIR] [--tsa-url URL --tsa-ca PEM]
  audit-seal.py stamp --tsa-url URL --tsa-ca PEM [--output-dir DIR]
  audit-seal.py verify [--output-dir DIR] [--allowed-signers FILE] [--tsa-ca PEM]

`seal` exports one UTC day (yesterday by default) of the identity, Kubernetes
API, database and security-finding audit indices, Vault's audit log and the
hosts' journal from Elasticsearch into
gzipped NDJSON files, then writes a manifest with each file's SHA-256 and
document count and the SHA-256 of the previous day's manifest, and signs it
(ssh-keygen -Y sign; the timer signs with the evidence key held in Vault, through
an agent). Each day therefore vouches for every day before it: a file changed,
a day removed or the order changed breaks a hash, a link or a signature, which
`verify` reports. With a time-stamping authority, each day's manifest also gets
an RFC 3161 token (MANIFEST.json.tsr, scripts/lib/timestamp.py) proving when it
existed, which the platform's own key cannot: a stamp that fails leaves the day
sealed and `stamp` retries it, and from the first stamped day on, `verify
--tsa-ca` requires a valid token on every day. The seals live in /var/lib/swirl-cloud/audit-seals, which the
host backup copies off the node. Without a retention lock at the storage
provider this is tamper-evident, not tamper-proof: someone with root can delete
the seals, but cannot change one without the change showing.
"""
import argparse
from datetime import date, datetime, timedelta, timezone
import gzip
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}\Z")

sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
from cloud_validation import SHA256_RE  # noqa: E402
from elastic_shell import ES_CURL  # noqa: E402
import timestamp  # noqa: E402

OUTPUT = Path(os.environ.get("SWIRL_AUDIT_SEALS", "/var/lib/swirl-cloud/audit-seals"))
NAMESPACE = "swirl-cloud-audit-seal"
# name: (index pattern, extra filter). Vault's audit device writes to its pod's
# log; the host journal holds SSH sign-ins, sudo and the firewall.
SOURCES = {"identity": ("identity-audit-*", None), "kubernetes": ("kubernetes-audit-*", None),
           "database": ("database-audit-*", None), "security-findings": ("security-findings-*", None),
           "vault": ("kubernetes-logs-v2-*", {"term": {"kubernetes.container_name": "vault"}}),
           "gitlab": ("kubernetes-logs-v2-*", {"term": {"kubernetes.container_name": "gitlab-audit-log"}}),
           "host": ("kubernetes-logs-host-*", None)}
PAGE = 2000
MANIFEST = "MANIFEST.json"
TOKEN = MANIFEST + timestamp.SUFFIX


def elasticsearch(method, path, body=None):
    """One request to Elasticsearch through its pod, with its own credentials."""
    script = ES_CURL + ('es_curl -sS -f -X "$1" -H "Content-Type: application/json" '
              '--data-binary @- "localhost:9200$2"')
    result = subprocess.run(["kubectl", "--request-timeout=120s", "-n", "infra", "exec", "-i", "deploy/elasticsearch", "--",
                             "sh", "-c", script, "sh", method, path], input=json.dumps(body or {}), capture_output=True,
                            text=True, timeout=300)
    if result.returncode:
        raise RuntimeError(f"Elasticsearch {method} {path.split('?')[0]}: {(result.stderr or result.stdout).strip()[-200:]}")
    return json.loads(result.stdout)


def export(pattern, day, target, request=elasticsearch, extra=None):
    """Every document of `pattern` (and `extra`, a filter) stamped on `day`, oldest
    first, as gzipped NDJSON; returns the count."""
    start = datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
    window = {"range": {"@timestamp": {"gte": start.isoformat(), "lt": (start + timedelta(days=1)).isoformat()}}}
    query = {"bool": {"filter": [window] + ([extra] if extra else [])}}
    pit = request("POST", f"/{pattern}/_pit?keep_alive=5m&ignore_unavailable=true&allow_no_indices=true")["id"]
    count, after = 0, None
    try:
        with gzip.open(target, "wt", encoding="utf-8") as output:
            while True:
                body = {"size": PAGE, "query": query, "pit": {"id": pit, "keep_alive": "5m"},
                        "sort": [{"@timestamp": "asc"}, {"_shard_doc": "asc"}]}
                if after:
                    body["search_after"] = after
                page = request("POST", "/_search", body)
                pit = page.get("pit_id", pit)
                hits = page["hits"]["hits"]
                for hit in hits:
                    output.write(json.dumps({"_index": hit["_index"], "_id": hit["_id"], **hit["_source"]},
                                            sort_keys=True, separators=(",", ":")) + "\n")
                count += len(hits)
                if len(hits) < PAGE:
                    break
                after = hits[-1]["sort"]
    finally:
        try:
            request("DELETE", "/_pit", {"id": pit})
        except RuntimeError:
            pass
    return count


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def days(output):
    return sorted(
        p for p in output.iterdir()
        if p.is_dir() and not p.is_symlink() and DAY_RE.fullmatch(p.name)
    ) if output.exists() else []


def _cleanup_partial_dir(partial, *, ignore_errors=False):
    if partial.exists() and not partial.is_symlink():
        for entry in partial.iterdir():
            try:
                entry.chmod(0o600)
            except OSError:
                if not ignore_errors:
                    raise
        shutil.rmtree(partial, ignore_errors=ignore_errors)


def _write_sealed_artifacts(partial, day, previous, earlier, request, sign_key, signer, stamper):
    files = {}
    for name, (pattern, extra) in SOURCES.items():
        target = partial / f"{name}.ndjson.gz"
        files[target.name] = {"documents": export(pattern, day, target, request, extra), "sha256": None}
        files[target.name]["sha256"] = sha256(target)
    manifest = {"day": day.isoformat(), "sealed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "previous_manifest_sha256": previous, "previous_day": earlier[-1].name if earlier else None, "files": files}
    (partial / MANIFEST).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    if sign_key:
        (signer or ssh_sign)(sign_key, partial / MANIFEST)
    if stamper:
        try:
            stamper(partial / MANIFEST)
        except timestamp.TimestampError as error:
            print(f"{day}: sealed without an outside time-stamp ({error}); `stamp` retries it", file=sys.stderr)
    for path in partial.iterdir():
        path.chmod(0o400)
    return manifest


def seal(day, output=OUTPUT, sign_key=None, request=elasticsearch, signer=None, stamper=None):
    if output.is_symlink():
        raise SystemExit(f"Refusing to seal audit logs through symlinked directory: {output}")
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory = output / day.isoformat()
    if directory.exists():
        raise SystemExit(f"{directory} is already sealed; seals are never rewritten")
    sealed = days(output)
    if sealed and sealed[-1].name > day.isoformat():
        raise SystemExit(f"{day} is before the last sealed day ({sealed[-1].name}); sealing it would break the chain")
    earlier = [d for d in sealed if d.name < day.isoformat()]
    previous = sha256(earlier[-1] / MANIFEST) if earlier else None
    partial = output / f".{day.isoformat()}.partial"
    if partial.is_symlink():
        raise SystemExit(f"Refusing to use symlinked partial seal directory: {partial}")
    _cleanup_partial_dir(partial, ignore_errors=False)
    partial.mkdir(mode=0o700)
    try:
        manifest = _write_sealed_artifacts(partial, day, previous, earlier, request, sign_key, signer, stamper)
        partial.rename(directory)
    except BaseException:
        _cleanup_partial_dir(partial, ignore_errors=True)
        raise
    return directory, manifest


def _validate_ssh_arg(value, label):
    s = str(value).strip()
    if not s or s.startswith("-") or any(ord(ch) < 32 for ch in s):
        raise ValueError(f"Invalid {label} for ssh-keygen: {value!r}")
    return s


def ssh_sign(key, path):
    safe_key = _validate_ssh_arg(key, "sign_key")
    safe_path = _validate_ssh_arg(path, "manifest path")
    subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", safe_key, "-n", NAMESPACE, safe_path], check=True,
                   stdin=subprocess.DEVNULL, timeout=30)


def chain_problems(directory, manifest, previous):
    """The manifest names its own day and links to the previous day's manifest."""
    problems = []
    expected_previous = sha256(previous / MANIFEST) if previous else None
    if manifest.get("day") != directory.name:
        problems.append(f"{directory.name}: the manifest is for {manifest.get('day')}")
    prev_claim = manifest.get("previous_manifest_sha256")
    prev_hash_ok = (
        prev_claim is None
        if expected_previous is None
        else (isinstance(prev_claim, str) and hmac.compare_digest(prev_claim, expected_previous))
    )
    if not prev_hash_ok or manifest.get("previous_day") != (previous.name if previous else None):
        problems.append(f"{directory.name}: does not follow {previous.name if previous else 'nothing'} (a day was removed or changed)")
    return problems


def file_problems(directory, manifest):
    """Files the manifest does not list, and listed files missing or changed."""
    problems = []
    listed = manifest.get("files")
    if not isinstance(listed, dict) or not listed:
        return [f"{directory.name}: manifest files map is missing or invalid"]
    dir_root = directory.resolve()
    present = {p.name for p in directory.iterdir()} - {MANIFEST, "MANIFEST.json.sig", TOKEN}
    for name in sorted(present - set(listed)):
        problems.append(f"{directory.name}: {name} is not in the manifest")
    for name, entry in sorted(listed.items()):
        if not isinstance(name, str) or Path(name).name != name or name in ("", ".", ".."):
            problems.append(f"{directory.name}: {name} is an invalid manifest filename")
            continue
        if not isinstance(entry, dict):
            problems.append(f"{directory.name}: {name} has malformed manifest metadata")
            continue
        raw_target = directory / name
        if raw_target.is_symlink():
            problems.append(f"{directory.name}: {name} is a symlink")
            continue
        target = raw_target.resolve()
        if target.parent != dir_root:
            problems.append(f"{directory.name}: {name} escapes sealed directory")
            continue
        if not target.exists():
            problems.append(f"{directory.name}: {name} is missing")
        else:
            expected_sha = entry.get("sha256")
            if not isinstance(expected_sha, str) or not SHA256_RE.fullmatch(expected_sha) or not hmac.compare_digest(sha256(target), expected_sha):
                problems.append(f"{directory.name}: {name} was changed")
    return problems


def signature_problems(directory, allowed_signers, signer_id):
    """The day's manifest is signed by an allowed signer."""
    signature = directory / "MANIFEST.json.sig"
    if not signature.exists() or signature.is_symlink():
        return [f"{directory.name}: unsigned"]
    try:
        safe_signers = _validate_ssh_arg(allowed_signers, "allowed_signers")
        safe_signer = _validate_ssh_arg(signer_id, "signer_id")
    except ValueError as error:
        return [f"{directory.name}: {error}"]
    with (directory / MANIFEST).open("rb") as manifest_file:
        try:
            result = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", safe_signers, "-I", safe_signer,
                                     "-n", NAMESPACE, "-s", str(signature)], stdin=manifest_file, capture_output=True,
                                    timeout=30)
        except subprocess.TimeoutExpired:
            return [f"{directory.name}: signature verification timed out"]
    return [f"{directory.name}: the signature does not verify"] if result.returncode else []


def stamped_since(output):
    """The sealed days from the first one with a time-stamp token on: each must have one."""
    sealed = days(output)
    first = next((index for index, directory in enumerate(sealed) if (directory / TOKEN).exists()), len(sealed))
    return sealed[first:]


def timestamp_problems(directory, manifest, tsa_ca):
    """The day's token is from the TSA, for this manifest, and not older than the seal."""
    try:
        when = timestamp.verify(directory / MANIFEST, tsa_ca)
    except timestamp.TimestampError as error:
        return [f"{directory.name}: {error}"]
    sealed_at = manifest.get("sealed_at")
    if sealed_at:
        try:
            sealed_dt = datetime.fromisoformat(str(sealed_at))
        except ValueError:
            return [f"{directory.name}: invalid sealed_at timestamp {sealed_at!r}"]
        if when < sealed_dt - timedelta(minutes=5):
            return [f"{directory.name}: time-stamped {when.isoformat()}, before it was sealed"]
    return []


def stamp(output, stamper):
    """Stamps the days after the first stamped one whose stamp failed; returns them."""
    done = []
    for directory in stamped_since(output):
        if not (directory / TOKEN).exists():
            stamper(directory / MANIFEST)
            (directory / TOKEN).chmod(0o400)
            done.append(directory.name)
    return done


def verify(output=OUTPUT, allowed_signers=None, signer_id="evidence", tsa_ca=None):
    """Problems found across every sealed day, oldest first (empty when intact)."""
    problems, previous = [], None
    stamped = {directory.name for directory in stamped_since(output)} if tsa_ca else set()
    for directory in days(output):
        manifest_path = directory / MANIFEST
        if manifest_path.is_symlink():
            problems.append(f"{directory.name}: manifest is a symlink")
            previous = None
            continue
        try:
            manifest = json.loads(manifest_path.read_text())
        except (OSError, ValueError):
            problems.append(f"{directory.name}: manifest missing or unreadable")
            previous = None
            continue
        if not isinstance(manifest, dict):
            problems.append(f"{directory.name}: manifest must be a JSON object")
            previous = None
            continue
        problems += chain_problems(directory, manifest, previous)
        problems += file_problems(directory, manifest)
        if allowed_signers:
            problems += signature_problems(directory, allowed_signers, signer_id)
        if directory.name in stamped:
            problems += timestamp_problems(directory, manifest, tsa_ca)
        previous = directory
    return problems


def pending_days(output=OUTPUT, today=None, limit=31):
    """Days to seal, oldest first: each day after the last sealed one up to
    yesterday (after downtime too, so no day is skipped), or yesterday alone."""
    yesterday = (today or datetime.now(timezone.utc).date()) - timedelta(days=1)
    sealed = days(output)
    if not sealed:
        return [yesterday]
    last = date.fromisoformat(sealed[-1].name)
    count = (yesterday - last).days
    if count > limit:
        raise SystemExit(f"{count} days have no seal since {last}; seal them with --day, oldest first, or start a new chain")
    return [last + timedelta(days=offset) for offset in range(1, count + 1)]


def _build_audit_seal_parser():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    seal_parser = commands.add_parser("seal")
    seal_parser.add_argument("--day", type=date.fromisoformat)
    seal_parser.add_argument("--sign-key", type=Path, help="SSH key (or public key with its agent) that signs the manifest")
    seal_parser.add_argument("--output-dir", type=Path, default=OUTPUT)
    stamp_parser = commands.add_parser("stamp")
    stamp_parser.add_argument("--output-dir", type=Path, default=OUTPUT)
    for each in (seal_parser, stamp_parser):
        each.add_argument("--tsa-url", required=each is stamp_parser, help="RFC 3161 time-stamping authority")
        each.add_argument("--tsa-ca", type=Path, required=each is stamp_parser, help="its certificate authority (PEM)")
    verify_parser = commands.add_parser("verify")
    verify_parser.add_argument("--output-dir", type=Path, default=OUTPUT)
    verify_parser.add_argument("--allowed-signers", type=Path)
    verify_parser.add_argument("--signer", default="evidence")
    verify_parser.add_argument("--tsa-ca", type=Path, help="check the time-stamp tokens against this authority")
    return parser


def _run_audit_seal_verify(args):
    problems = verify(args.output_dir, args.allowed_signers, args.signer, args.tsa_ca)
    sealed = len(days(args.output_dir))
    if problems:
        print("\n".join(problems))
        print(f"{len(problems)} problem(s) across {sealed} sealed days.")
        return 1
    stamped = len(stamped_since(args.output_dir)) if args.tsa_ca else 0
    print(f"{sealed} sealed days intact{' and signed' if args.allowed_signers else ''}"
          f"{f', {stamped} time-stamped by the TSA' if stamped else ''}.")
    return 0


def main(argv=None):
    args = _build_audit_seal_parser().parse_args(argv)
    stamper = None
    if args.command in ("seal", "stamp") and args.tsa_url:
        if not args.tsa_ca or not args.tsa_ca.is_file():
            raise SystemExit("--tsa-url needs --tsa-ca, the authority's certificate (PEM)")
        def stamper(path):
            return timestamp.stamp(path, args.tsa_url, args.tsa_ca)
    if args.command == "stamp":
        try:
            done = stamp(args.output_dir, stamper)
        except timestamp.TimestampError as error:
            print(f"Time-stamping failed: {error}", file=sys.stderr)
            return 1
        print(f"Time-stamped {len(done)} day(s) whose stamp had failed{': ' + ', '.join(done) if done else ''}.")
        return 0
    if args.command == "seal":
        # Checked before any day is exported, so a wrong path cannot leave half-sealed days.
        if args.sign_key and not args.sign_key.is_file():
            raise SystemExit(f"--sign-key {args.sign_key} is not a readable file")
        for day in [args.day] if args.day else pending_days(args.output_dir):
            directory, manifest = seal(day, args.output_dir, args.sign_key, stamper=stamper)
            total = sum(entry["documents"] for entry in manifest["files"].values())
            print(f"Sealed {day}: {total} audit records in {directory}")
        return 0
    return _run_audit_seal_verify(args)


if __name__ == "__main__":
    sys.exit(main())
