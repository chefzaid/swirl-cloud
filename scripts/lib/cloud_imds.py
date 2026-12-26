#!/usr/bin/env python3
"""EC2/OpenStack-compatible VM Instance Metadata Service (IMDS) for Swirl Cloud.

Generates deterministic, zero-secret instance metadata for KubeVirt VMs so
guest cloud-init, Ansible, and monitoring agents can query instance identity,
placement, network addresses, and authorized SSH keys without cluster API access.
"""

from __future__ import annotations

import json


def build_vm_imds_document(resource: dict, *, zone: str = "a") -> dict:
    """Return an EC2/OpenStack-compatible IMDS document for a VM resource."""
    if resource.get("kind") != "vm":
        raise ValueError(f"IMDS is only supported for 'vm' resources, got {resource.get('kind')!r}")
    spec = resource.get("spec") or {}
    endpoints = resource.get("endpoints") or {}
    region = str(resource.get("region") or "eu-west-1")
    az = str(spec.get("zone") or f"{region}{zone}")
    ssh_keys = []
    if spec.get("sshPublicKey"):
        ssh_keys.append(str(spec["sshPublicKey"]).strip())
    for k in (spec.get("sshAuthorizedKeys") or []):
        ks = str(k).strip()
        if ks and ks not in ssh_keys:
            ssh_keys.append(ks)
    local_ipv4 = str(endpoints.get("privateIpv4") or endpoints.get("ip") or "")
    public_ipv6 = str(endpoints.get("publicIpv6") or "")
    hostname = str(resource.get("name") or resource["id"])
    meta = {
        "ami-id": str(spec.get("image") or "ubuntu-24.04-lts"),
        "hostname": f"{hostname}.internal",
        "instance-id": resource["id"],
        "instance-type": resource.get("size", "vm-standard-2"),
        "local-hostname": hostname,
        "local-ipv4": local_ipv4,
        "public-ipv6": public_ipv6,
        "placement": {
            "region": region,
            "availability-zone": az,
        },
        "public-keys": {
            f"{idx}=swirl-key-{idx}": {"openssh-key": key}
            for idx, key in enumerate(ssh_keys)
        },
        "tags": {
            "org": resource.get("org_id", ""),
            "project": resource.get("project_id", ""),
            **(resource.get("tags") or {}),
        },
        "security": {
            "ssh_pwauth": False,
            "confidential_vm": bool(spec.get("confidential") or spec.get("sevSnp")),
            "imds_version": "v2-token-required",
        },
    }
    return {
        "schemaVersion": "2026-01-01",
        "linkLocalEndpoint": "http://169.254.169.254/latest/meta-data/",
        "meta-data": meta,
        "user-data-hint": f"#cloud-config\nhostname: {hostname}\nssh_pwauth: false\n",
        "json": json.dumps(meta, indent=2, sort_keys=True),
    }


def lookup_imds_path(doc: dict, subpath: str) -> tuple[str, str]:
    """Resolve an IMDS path like 'instance-id' or 'placement/region' to (content_type, body)."""
    clean = (subpath or "").strip("/")
    meta = doc.get("meta-data") or {}
    if not clean:
        return "text/plain", "\n".join(sorted(meta.keys())) + "\n"
    cur = meta
    for seg in clean.split("/"):
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        else:
            raise KeyError(f"IMDS metadata key not found: {clean!r}")
    if isinstance(cur, dict):
        return "text/plain", "\n".join(sorted(cur.keys())) + "\n"
    return "text/plain", f"{cur}\n"
