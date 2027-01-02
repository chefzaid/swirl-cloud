#!/usr/bin/env python3
"""RFC 3161 time-stamp tokens from an outside authority (TODO §65).

A signature made with the platform's own key proves who signed, not when: an
administrator could rebuild last year's evidence and sign it again. A token from
a time-stamping authority (TSA) outside the platform proves that a file existed,
unchanged, at the time the TSA states. Only the file's SHA-256 leaves the host.

  timestamp.py stamp FILE --tsa-url URL --tsa-ca PEM    write FILE.tsr
  timestamp.py verify FILE --tsa-ca PEM                 check FILE.tsr, print its time

The token is checked against the request (digest and nonce) and the TSA's
certificate authority before it is kept, so a wrong or forged answer is never
written. openssl does the ASN.1 and the cryptography.
"""
import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

SUFFIX = ".tsr"
MAX_REPLY_BYTES = 1_048_576


class TimestampError(RuntimeError):
    pass


def _openssl(*args):
    try:
        result = subprocess.run(
            ["openssl", "ts", *args],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        raise TimestampError("openssl ts timed out after 30s") from None
    if result.returncode:
        lines = (result.stderr or result.stdout).strip().splitlines()
        raise TimestampError(lines[-1] if lines else "openssl ts failed")
    return result.stdout


def token_path(path):
    return Path(str(path) + SUFFIX)


def post(url, query, timeout=30):
    """The TSA's answer to a DER time-stamp query."""
    clean = str(url or "").strip()
    if not clean.startswith(("http://", "https://")):
        raise TimestampError(f"TSA URL must use http:// or https://, got {url!r}")
    request = urllib.request.Request(clean, data=query, method="POST", headers={
        "Content-Type": "application/timestamp-query", "Accept": "application/timestamp-reply",
        "User-Agent": "swirl-cloud-timestamp"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = response.read(MAX_REPLY_BYTES + 1)
    except urllib.error.HTTPError as err:
        with err:
            raise TimestampError(f"TSA at {clean} returned HTTP {err.code}") from None
    if len(data) > MAX_REPLY_BYTES:
        raise TimestampError(f"TSA reply from {clean} exceeded {MAX_REPLY_BYTES} byte safety limit")
    return data


def _atomic_write_token(target: Path, data: bytes) -> None:
    if target.is_symlink():
        raise TimestampError(f"Refusing to overwrite symlink token target {target}")
    tmp_name = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=target.parent, prefix=f".{target.name}.", suffix=".tmp", delete=False
        ) as fh:
            tmp_name = fh.name
            fh.write(data)
            fh.flush()
        os.replace(tmp_name, target)
        tmp_name = None
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def stamp(path, url, ca_file, send=post):
    """Asks the TSA at URL for a token over PATH, checks it and writes PATH.tsr.
    Returns the time the token states; raises TimestampError and writes nothing
    when the TSA cannot be reached or its answer does not verify."""
    path, ca_file = Path(path), Path(ca_file)
    if not path.is_file():
        raise TimestampError(f"{path} is not a file")
    if not ca_file.is_file():
        raise TimestampError(f"the TSA certificate authority {ca_file} is missing")
    with tempfile.TemporaryDirectory(prefix="swirl-cloud-tsa.") as work:
        query, reply = Path(work) / "request.tsq", Path(work) / "reply.tsr"
        _openssl("-query", "-data", str(path), "-sha256", "-cert", "-out", str(query))
        try:
            reply.write_bytes(send(url, query.read_bytes()))
        except OSError as error:
            raise TimestampError(f"the TSA at {url} did not answer: {error}") from error
        # Against the query: the same digest and nonce, a granted status, a valid TSA signature.
        _openssl("-verify", "-queryfile", str(query), "-in", str(reply), "-CAfile", str(ca_file))
        target = token_path(path)
        _atomic_write_token(target, reply.read_bytes())
    return stamped_at(target)


def stamped_at(token):
    """The time a token states, as an aware UTC datetime."""
    text = _openssl("-reply", "-in", str(token), "-text")
    match = re.search(r"^Time stamp: ([^\n]+)$", text, re.M)
    if not match:
        raise TimestampError(f"{token} states no time")
    value = re.sub(r"\.\d+", "", match.group(1)).replace("GMT", "").split()
    return datetime.strptime(" ".join(value), "%b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)


def verify(path, ca_file):
    """The time PATH's token proves PATH existed; raises TimestampError when the
    token is missing, belongs to other content or is not from the TSA."""
    token = token_path(path)
    if not token.is_file():
        raise TimestampError(f"{path} has no time-stamp token")
    _openssl("-verify", "-data", str(path), "-in", str(token), "-CAfile", str(ca_file))
    return stamped_at(token)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    stamp_parser = commands.add_parser("stamp")
    stamp_parser.add_argument("file", type=Path)
    stamp_parser.add_argument("--tsa-url", required=True)
    stamp_parser.add_argument("--tsa-ca", type=Path, required=True)
    verify_parser = commands.add_parser("verify")
    verify_parser.add_argument("file", type=Path)
    verify_parser.add_argument("--tsa-ca", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        when = stamp(args.file, args.tsa_url, args.tsa_ca) if args.command == "stamp" else verify(args.file, args.tsa_ca)
    except TimestampError as error:
        print(f"{args.file}: {error}", file=sys.stderr)
        return 1
    print(f"{args.file}: time-stamped {when.isoformat()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
