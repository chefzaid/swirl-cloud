#!/usr/bin/env python3
"""Render K3s /etc/rancher/k3s/registries.yaml for in-cluster pull-through mirrors (TODO §63).

Maps the platform Registry plus all five upstream registries (docker.io, quay.io,
ghcr.io, docker.elastic.co, registry.k8s.io) to their deterministic in-cluster
pull-through cache ClusterIPs so pod restarts and node recoveries never depend on
Docker Hub rate limits or external internet availability.
"""

from __future__ import annotations

import argparse
import re
import sys
from urllib.parse import urlparse
import yaml

HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(?::[0-9]{1,5})?\Z")

UPSTREAM_MIRRORS = (
    ("docker.io", "http://10.43.255.241:5000", "https://registry-1.docker.io"),
    ("quay.io", "http://10.43.255.242:5000", "https://quay.io"),
    ("ghcr.io", "http://10.43.255.243:5000", "https://ghcr.io"),
    ("docker.elastic.co", "http://10.43.255.244:5000", "https://docker.elastic.co"),
    ("registry.k8s.io", "http://10.43.255.245:5000", "https://registry.k8s.io"),
)


def build_registries_yaml(
    *,
    registry_host: str,
    registry_endpoint: str = "http://10.43.255.251:5050",
    air_gapped: bool = False,
) -> dict:
    """Return a K3s registries.yaml mapping for platform + upstream pull-through caches."""
    host = str(registry_host or "").strip()
    if not HOST_RE.fullmatch(host) or ".." in host:
        raise ValueError(f"Invalid registry_host {registry_host!r}")
    ep = str(registry_endpoint or "").strip()
    parsed_ep = urlparse(ep)
    if parsed_ep.scheme not in ("http", "https") or not parsed_ep.hostname or any(ch.isspace() or ord(ch) < 32 for ch in ep):
        raise ValueError(f"registry_endpoint must be an http(s):// URL with a valid hostname, got {registry_endpoint!r}")
    mirrors = {host: {"endpoint": [ep]}}
    for upstream, local_ep, remote_ep in UPSTREAM_MIRRORS:
        endpoints = [local_ep] if air_gapped else [local_ep, remote_ep]
        mirrors[upstream] = {"endpoint": endpoints}
    return {"mirrors": mirrors}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry-host", required=True, help="Platform registry hostname (e.g. registry.example.com)")
    parser.add_argument("--registry-endpoint", default="http://10.43.255.251:5050")
    parser.add_argument("--air-gapped", action="store_true", help="Omit external upstream fallback endpoints")
    args = parser.parse_args(argv)
    doc = build_registries_yaml(
        registry_host=args.registry_host,
        registry_endpoint=args.registry_endpoint,
        air_gapped=args.air_gapped,
    )
    sys.stdout.write(yaml.safe_dump(doc, sort_keys=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
