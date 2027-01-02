#!/usr/bin/env python3
"""Live runner for the synthetic OCI v2 Registry push/pull/delete probe (TODO §38).

  registry-push-probe.py [--registry-url URL] [--repository GROUP/PROJ/probe]
                         [--username USER] [--token-file PATH]
                         [--metrics-file PATH] [--json]

Authenticates with a dedicated non-admin push-scoped credential (read_registry,
write_registry), exchanges it via the registry's Bearer JWT challenge, pushes a
tiny synthetic OCI artifact, pulls it back to verify its SHA-256 digest,
deletes the manifest by digest, and optionally writes Prometheus textfile
metrics atomically (`swirl_registry_push_pull_probe_success`).
"""
from __future__ import annotations

import argparse
import base64
import json
import math
import os
from pathlib import Path
import re
import ssl
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
from registry_push_probe import (  # noqa: E402
    RegistryProbeConfig,
    render_prometheus_metrics,
    run_synthetic_probe,
)

BEARER_PARAM_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_-]*)="([^"]*)"')


def parse_bearer_challenge(header: str) -> dict[str, str]:
    """Parse a `Bearer realm="...",service="...",scope="..."` challenge."""
    text = (header or "").strip()
    if not text.lower().startswith("bearer "):
        return {}
    return {m.group(1).lower(): m.group(2) for m in BEARER_PARAM_RE.finditer(text[7:])}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args):
        return None


def _urlopen(req: urllib.request.Request, *, timeout: float, context: ssl.SSLContext | None) -> tuple[int, dict[str, str], bytes]:
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers.items()), resp.read(2 * 1024 * 1024)
    except urllib.error.HTTPError as err:
        with err:
            return err.code, dict(err.headers.items()), err.read(2 * 1024 * 1024)


def fetch_bearer_token(
    registry_url: str,
    repository: str,
    username: str,
    password: str,
    *,
    timeout: float = 30.0,
    context: ssl.SSLContext | None = None,
    opener=_urlopen,
) -> str:
    """Discover the JWT auth realm from /v2/ and exchange Basic credentials for a scoped Bearer token."""
    base = registry_url.rstrip("/")
    st, hdrs, _ = opener(
        urllib.request.Request(f"{base}/v2/", method="GET", headers={"User-Agent": "swirl-cloud-registry-probe"}),
        timeout=timeout,
        context=context,
    )
    if st != 401:
        raise RuntimeError(f"Expected 401 challenge from {base}/v2/, got HTTP {st}")
    www_auth = next((v for k, v in hdrs.items() if k.lower() == "www-authenticate"), "")
    challenge = parse_bearer_challenge(www_auth)
    realm = challenge.get("realm", "")
    service = challenge.get("service", "")
    parsed_realm = urllib.parse.urlparse(realm)
    if parsed_realm.scheme != "https" or not parsed_realm.hostname or parsed_realm.username or parsed_realm.password:
        raise RuntimeError(f"Registry auth realm must use HTTPS without embedded credentials: {realm!r}")
    query = urllib.parse.urlencode([
        ("service", service),
        ("scope", f"repository:{repository.strip('/')}:pull,push,*"),
    ])
    sep = ("?", "&")[bool(parsed_realm.query)]
    token_url = f"{realm}{sep}{query}"
    basic = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    st, _, body = opener(
        urllib.request.Request(
            token_url,
            method="GET",
            headers={
                "Authorization": f"Basic {basic}",
                "Accept": "application/json",
                "User-Agent": "swirl-cloud-registry-probe",
            },
        ),
        timeout=timeout,
        context=context,
    )
    if st != 200:
        raise RuntimeError(f"Registry token exchange returned HTTP {st}")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Registry token exchange returned invalid JSON: {exc}") from None
    if not isinstance(payload, dict):
        raise RuntimeError("Registry token exchange returned non-object JSON")
    token = payload.get("token") or payload.get("access_token")
    if not token:
        raise RuntimeError("Registry token exchange returned no token")
    return str(token)


def make_live_oci_caller(
    registry_url: str,
    bearer_token: str,
    *,
    timeout: float = 30.0,
    context: ssl.SSLContext | None = None,
    opener=_urlopen,
):
    base = registry_url.rstrip("/")

    def call(method: str, path: str, body: bytes | None, headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        if not path.startswith("/"):
            raise ValueError(f"OCI path must start with '/': {path!r}")
        req_headers = {
            "Authorization": f"Bearer {bearer_token}",
            "User-Agent": "swirl-cloud-registry-probe",
            **headers,
        }
        req = urllib.request.Request(f"{base}{path}", data=body, method=method, headers=req_headers)
        return opener(req, timeout=timeout, context=context)

    return call


def write_metrics_atomic(path: Path, content: str) -> None:
    if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
        raise ValueError(f"Refusing to write registry probe metrics through symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def render_full_metrics(result: dict, now_epoch: int) -> str:
    base = render_prometheus_metrics(result)
    repo = str(result["repository"]).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return (
        base
        + "# HELP swirl_registry_push_pull_probe_last_run_timestamp_seconds Unix timestamp of the last synthetic registry probe.\n"
        + "# TYPE swirl_registry_push_pull_probe_last_run_timestamp_seconds gauge\n"
        + f'swirl_registry_push_pull_probe_last_run_timestamp_seconds{{repository="{repo}"}} {now_epoch}\n'
    )


def _load_probe_token(token_file: str) -> str:
    if token_file:
        token_path = Path(token_file)
        if token_path.is_symlink() or not token_path.is_file():
            raise SystemExit(f"Refusing symlinked or non-regular token file: {token_path}")
        token = token_path.read_text(encoding="utf-8").strip()
    else:
        token = os.environ.get("REGISTRY_PROBE_TOKEN", "").strip()
    if not token:
        raise SystemExit("Registry probe token is required (--token-file or REGISTRY_PROBE_TOKEN).")
    return token


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--registry-url", default=os.environ.get("REGISTRY_PROBE_URL", ""))
    parser.add_argument("--repository", default=os.environ.get("REGISTRY_PROBE_REPOSITORY", ""))
    parser.add_argument("--username", default=os.environ.get("REGISTRY_PROBE_USERNAME", ""))
    parser.add_argument("--token-file", default=os.environ.get("REGISTRY_PROBE_TOKEN_FILE", ""))
    parser.add_argument("--scopes", default=os.environ.get("REGISTRY_PROBE_SCOPES", "read_registry,write_registry"))
    parser.add_argument("--fixed-tag", default=os.environ.get("REGISTRY_PROBE_FIXED_TAG", ""),
                        help="overwrite a single fixed tag (e.g. probe-latest) when write_registry cannot DELETE")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--metrics-file", default=os.environ.get("SWIRL_REGISTRY_PROBE_METRICS_FILE", ""))
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)

    if not math.isfinite(args.timeout) or args.timeout <= 0:
        raise SystemExit("--timeout must be a positive finite number of seconds.")

    scopes = tuple(s.strip() for s in args.scopes.split(",") if s.strip())
    cfg = RegistryProbeConfig(
        registry_url=args.registry_url,
        repository=args.repository,
        username=args.username,
        scopes=scopes,
    )
    cfg.validate()
    token = _load_probe_token(args.token_file)

    started = time.monotonic()
    try:
        bearer = fetch_bearer_token(cfg.registry_url, cfg.repository, cfg.username, token, timeout=args.timeout)
        result = run_synthetic_probe(
            cfg,
            http_call=make_live_oci_caller(cfg.registry_url, bearer, timeout=args.timeout),
            fixed_tag=args.fixed_tag or None,
        )
    except Exception as exc:  # noqa: BLE001
        result = {
            "ok": False,
            "repository": cfg.repository.strip("/"),
            "tag": "",
            "manifestDigest": "",
            "durationSeconds": round(max(0.0, time.monotonic() - started), 6),
            "steps": [],
            "error": str(exc),
        }

    metrics_text = render_full_metrics(result, int(time.time()))
    if args.metrics_file:
        write_metrics_atomic(Path(args.metrics_file), metrics_text)

    if args.as_json:
        print(json.dumps(result, indent=2))
    else:
        ok = bool(result["ok"])
        status = ("FAIL", "PASS")[ok]
        detail = (f"error={result['error']}", f"digest={result['manifestDigest']}")[ok]
        print(f"[{status}] registry push/pull/delete probe ({result['repository']}, {result['durationSeconds']:.2f}s): {detail}")
    return int(not result["ok"])


if __name__ == "__main__":
    sys.exit(main())
