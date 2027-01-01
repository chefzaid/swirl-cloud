#!/usr/bin/env python3
"""OpenTofu / Terraform HCL exporter for Swirl Cloud control-plane projects (ADR 0043, TODO §54)."""

import json
import re

IDENT_RE = re.compile(r"[^a-z0-9_]+")


def _tf_ident(name):
    cleaned = IDENT_RE.sub("_", name.lower()).strip("_")
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"r_{cleaned}"
    return cleaned


def _hcl_string(value):
    escaped = str(value).replace("${", "$${").replace("%{", "%%{")
    return json.dumps(escaped)


def _hcl_map(mapping, indent=2):
    if not mapping:
        return "{}"
    pad = " " * indent
    inner = " " * (indent + 2)
    lines = ["{"]
    for key in sorted(mapping):
        lines.append(f"{inner}{_hcl_string(key)} = {_hcl_string(mapping[key])}")
    lines.append(f"{pad}}}")
    return "\n".join(lines)


_KIND_ORDER = {
    "network": 0, "public_ip": 1, "volume": 2, "vm": 3, "firewall": 4,
    "postgres": 5, "valkey": 6, "clickhouse": 7, "mariadb": 7, "kafka": 7,
    "rabbitmq": 7, "nats": 7, "opensearch": 7, "qdrant": 7, "ferretdb": 7,
    "kubernetes": 8, "bucket": 9, "loadbalancer": 10, "runner": 11,
}


def _hcl_ref(val, id_to_ref):
    ref = id_to_ref.get(val)
    return f"{ref}.id" if ref else _hcl_string(val)


def _render_vm_tofu_lines(spec, id_to_ref):
    lines = [f"  image  = {_hcl_string(spec.get('image', 'ubuntu-24.04-lts'))}"]
    if spec.get("networkId"):
        lines.append(f"  network_id = {_hcl_ref(spec['networkId'], id_to_ref)}")
    if isinstance(spec.get("volumeIds"), list) and spec["volumeIds"]:
        refs = [_hcl_ref(v, id_to_ref) for v in spec["volumeIds"]]
        lines.append(f"  volume_ids = [{', '.join(refs)}]")
    if spec.get("confidential") is True or spec.get("sevSnp") is True:
        lines.append("  confidential_vm = true")
    raw_gpus = spec.get("gpus")
    if raw_gpus and not isinstance(raw_gpus, bool):
        lines.append(f"  gpus = {int(raw_gpus)}")
    if spec.get("gpuDeviceName"):
        lines.append(f"  gpu_device_name = {_hcl_string(spec['gpuDeviceName'])}")
    return lines


_SIMPLE_STRING_ATTRS = {
    "volume": (("accessMode", "access_mode"), ("storageClass", "storage_class")),
    "valkey": (("passwordSecret", "password_secret"),),
    "kubernetes": (("version", "kubernetes_version"),),
    "bucket": (("bucketClass", "bucket_class"),),
}


def _render_postgres_tofu_lines(spec):
    lines = []
    if spec.get("backupDestinationPath"):
        lines.append(f"  backup_destination_path = {_hcl_string(spec['backupDestinationPath'])}")
    if spec.get("extensions"):
        exts = ", ".join(_hcl_string(e) for e in sorted(spec["extensions"]))
        lines.append(f"  extensions = [{exts}]")
    if spec.get("pitrTargetTime"):
        lines.append(f"  pitr_target_time = {_hcl_string(spec['pitrTargetTime'])}")
    return lines


def _render_firewall_tofu_lines(spec, id_to_ref):
    lines = []
    if spec.get("targetResourceId"):
        lines.append(f"  target_resource_id = {_hcl_ref(spec['targetResourceId'], id_to_ref)}")
    if spec.get("ingress"):
        lines.append(f"  ingress_rules_json = {_hcl_string(json.dumps(spec['ingress'], sort_keys=True))}")
    if spec.get("egress"):
        lines.append(f"  egress_rules_json = {_hcl_string(json.dumps(spec['egress'], sort_keys=True))}")
    return lines


def _render_loadbalancer_tofu_lines(spec, id_to_ref):
    lines = []
    if spec.get("visibility"):
        lines.append(f"  visibility = {_hcl_string(spec['visibility'])}")
    if spec.get("floatingIpId"):
        lines.append(f"  floating_ip_id = {_hcl_ref(spec['floatingIpId'], id_to_ref)}")
    return lines


def _render_public_ip_tofu_lines(spec):
    lines = []
    if spec.get("reverseDns"):
        lines.append(f"  reverse_dns = {_hcl_string(spec['reverseDns'])}")
    if spec.get("allowSmtpPort25") is True:
        lines.append("  allow_smtp_port_25 = true")
    return lines


def _render_edge_tofu_lines(kind, spec, id_to_ref):
    if kind == "network":
        return [f"  cidr   = {_hcl_string(spec.get('cidr', '10.240.0.0/24'))}"]
    if kind == "firewall":
        return _render_firewall_tofu_lines(spec, id_to_ref)
    if kind == "loadbalancer":
        return _render_loadbalancer_tofu_lines(spec, id_to_ref)
    if kind == "public_ip":
        return _render_public_ip_tofu_lines(spec)
    return []


def _render_kind_tofu_lines(kind, spec, id_to_ref):
    if kind == "vm":
        return _render_vm_tofu_lines(spec, id_to_ref)
    if kind == "postgres":
        return _render_postgres_tofu_lines(spec)
    if kind in _SIMPLE_STRING_ATTRS:
        return [
            f"  {hcl_attr} = {_hcl_string(spec[spec_key])}"
            for spec_key, hcl_attr in _SIMPLE_STRING_ATTRS[kind]
            if spec.get(spec_key)
        ]
    return _render_edge_tofu_lines(kind, spec, id_to_ref)


def _render_tofu_resource_lines(res, ident, id_to_ref):
    kind = res["kind"]
    spec = res.get("spec") or {}
    lines = [
        f'resource "swirlcloud_{kind}" "{ident}" {{',
        f"  name   = {_hcl_string(res['name'])}",
        f"  region = {_hcl_string(res['region'])}",
    ]
    if kind not in ("network", "firewall"):
        lines.append(f"  size   = {_hcl_string(res['size'])}")
    lines.extend(_render_kind_tofu_lines(kind, spec, id_to_ref))
    if res.get("tags"):
        lines.append(f"  tags = {_hcl_map(res['tags'], indent=2)}")
    lines.extend(["}", ""])
    return lines


def render_opentofu(org_id, project_id, resources, *, endpoint="http://127.0.0.1:8090/v1"):
    """Return a deterministic OpenTofu HCL document representing a project's resources."""
    lines = [
        "# Generated by swirl-cli.py export-tofu (ADR 0043).",
        "# Compatible with OpenTofu >= 1.8 and the Swirl Cloud /v1 API.",
        "",
        "terraform {",
        "  required_version = \">= 1.8.0\"",
        "  required_providers {",
        "    swirlcloud = {",
        "      source  = \"registry.opentofu.org/swirl-cloud/swirlcloud\"",
        "      version = \"~> 0.1\"",
        "    }",
        "  }",
        "}",
        "",
        "variable \"swirl_cloud_endpoint\" {",
        "  type    = string",
        f"  default = {_hcl_string(endpoint)}",
        "}",
        "",
        "variable \"swirl_cloud_api_key\" {",
        "  type      = string",
        "  sensitive = true",
        "}",
        "",
        "provider \"swirlcloud\" {",
        "  endpoint = var.swirl_cloud_endpoint",
        "  api_key  = var.swirl_cloud_api_key",
        f"  org      = {_hcl_string(org_id)}",
        f"  project  = {_hcl_string(project_id)}",
        "}",
        "",
    ]

    id_to_ref = {}
    used_idents = set()
    ordered = sorted(resources, key=lambda r: (_KIND_ORDER.get(r["kind"], 99), r["name"], r["id"]))
    for res in ordered:
        base = _tf_ident(res["name"])
        ident = base
        suffix = 2
        while (res["kind"], ident) in used_idents:
            ident = f"{base}_{suffix}"
            suffix += 1
        used_idents.add((res["kind"], ident))
        id_to_ref[res["id"]] = f"swirlcloud_{res['kind']}.{ident}"

    for res in ordered:
        ident = id_to_ref[res["id"]].split(".", 1)[1]
        lines.extend(_render_tofu_resource_lines(res, ident, id_to_ref))

    return "\n".join(lines)
