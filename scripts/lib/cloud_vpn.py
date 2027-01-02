#!/usr/bin/env python3
"""Per-project WireGuard site-to-site VPN gateway compiler and key-rotation engine (TODO §54).

Compiles validated WireGuard site-to-site tunnel declarations into declarative
Kubernetes manifests (`ExternalSecret` for Vault-backed private/preshared keys,
peer-topology `ConfigMap`, hardened gateway `Deployment`, UDP `Service`, and
strict `NetworkPolicy`) with zero plaintext key material in rendered YAML.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import re

import cloud_validation as cv

ENDPOINT_RE = re.compile(r"^[a-zA-Z0-9._-]+:[0-9]{1,5}\Z")
DIGEST_IMAGE_RE = cv.DIGEST_IMAGE_RE
DEFAULT_IMAGE = "ghcr.io/swirl-cloud/wireguard-gateway:1.0.20250501@sha256:0000000000000000000000000000000000000000000000000000000000005182"


class CloudVpnError(ValueError):
    pass


def validate_slug(value: str, label: str) -> str:
    return cv.validate_slug(value, label, error_cls=CloudVpnError)


def validate_wg_public_key(key: str, label: str = "peer_public_key") -> str:
    if not isinstance(key, str) or len(key.strip()) != 44:
        raise CloudVpnError(f"{label} must be a 44-char base64 X25519 key")
    try:
        raw = base64.b64decode(key.strip(), validate=True)
    except Exception as exc:
        raise CloudVpnError(f"{label} is not valid base64: {exc}") from exc
    if len(raw) != 32 or raw == b"\x00" * 32:
        raise CloudVpnError(f"{label} must decode to 32 non-zero bytes")
    return key.strip()


def key_fingerprint(public_key: str) -> str:
    validate_wg_public_key(public_key)
    digest = hashlib.sha256(public_key.encode("utf-8")).hexdigest()[:16]
    return f"wg-sha256:{digest}"


def _validate_remote_cidr(
    raw: str,
    proj_net: ipaddress.IPv4Network,
    tun_net: ipaddress.IPv4Network,
    parsed_remotes: list[ipaddress.IPv4Network],
    allow_default: bool,
) -> ipaddress.IPv4Network:
    try:
        net = ipaddress.IPv4Network(raw, strict=True)
    except ValueError as exc:
        raise CloudVpnError(f"Invalid remote_cidr {raw!r}: {exc}") from exc
    if net.prefixlen <= 1 and not allow_default:
        raise CloudVpnError("Refusing 0.0.0.0/0 or /1 split-world remote_cidr without explicit allow_default_route=True")
    if net.overlaps(proj_net):
        raise CloudVpnError(f"remote_cidr {net} overlaps project_cidr {proj_net}")
    if net.overlaps(tun_net):
        raise CloudVpnError(f"remote_cidr {net} overlaps tunnel_cidr {tun_net}")
    for prev in parsed_remotes:
        if net.overlaps(prev):
            raise CloudVpnError(f"remote_cidr {net} overlaps existing remote_cidr {prev}")
    return net


def _parse_ipv4_network(raw: str, label: str) -> ipaddress.IPv4Network:
    try:
        return ipaddress.IPv4Network(raw, strict=True)
    except ValueError as exc:
        raise CloudVpnError(f"Invalid {label} {raw!r}: {exc}") from exc


def validate_cidrs(
    *,
    project_cidr: str,
    remote_cidrs: list[str],
    tunnel_cidr: str = "169.254.250.0/30",
    allow_default_route: bool = False,
) -> tuple[ipaddress.IPv4Network, list[ipaddress.IPv4Network], ipaddress.IPv4Network]:
    proj_net = _parse_ipv4_network(project_cidr, "project_cidr")
    tun_net = _parse_ipv4_network(tunnel_cidr, "tunnel_cidr")
    if tun_net.prefixlen > 30:
        raise CloudVpnError(f"tunnel_cidr must provide at least 2 host addresses (/30 or larger), got {tunnel_cidr}")

    if not isinstance(remote_cidrs, (list, tuple)) or not remote_cidrs:
        raise CloudVpnError("At least one remote_cidr is required for site-to-site VPN")

    if not isinstance(allow_default_route, bool):
        raise CloudVpnError("allow_default_route must be a boolean")
    allow_default = allow_default_route is True
    parsed_remotes: list[ipaddress.IPv4Network] = []
    for raw in remote_cidrs:
        parsed_remotes.append(_validate_remote_cidr(raw, proj_net, tun_net, parsed_remotes, allow_default))

    if proj_net.overlaps(tun_net):
        raise CloudVpnError(f"project_cidr {proj_net} overlaps tunnel_cidr {tun_net}")

    return proj_net, parsed_remotes, tun_net


def validate_endpoint(endpoint: str) -> str:
    if not isinstance(endpoint, str) or not ENDPOINT_RE.fullmatch(endpoint):
        raise CloudVpnError(f"Invalid peer_endpoint {endpoint!r}; expected host:port")
    host, port_s = endpoint.rsplit(":", 1)
    port = int(port_s)
    if port < 1 or port > 65535:
        raise CloudVpnError(f"Invalid peer_endpoint port {port}")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast):
        raise CloudVpnError(f"Forbidden peer_endpoint IP {host!r}")
    host_l = host.lower().rstrip(".")
    if host_l in ("localhost", "localhost.localdomain") or host_l.endswith((".localhost", ".cluster.local")):
        raise CloudVpnError(f"Forbidden internal peer_endpoint hostname {host!r}")
    return endpoint


def _build_vpn_deployment(
    *, resource_name: str, namespace: str, labels: dict, key_generation: int,
    local_pk: str, image: str, listen_port: int, secret_name: str,
) -> dict:
    return {
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": resource_name, "namespace": namespace, "labels": labels},
        "spec": {
            "replicas": 1, "strategy": {"type": "Recreate"},
            "selector": {"matchLabels": {"app.kubernetes.io/instance": resource_name}},
            "template": {
                "metadata": {
                    "labels": labels,
                    "annotations": {
                        "swirl.cloud/key-generation": f"v{key_generation}",
                        "swirl.cloud/local-key-fingerprint": key_fingerprint(local_pk),
                    },
                },
                "spec": {
                    "automountServiceAccountToken": False,
                    "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{
                        "name": "wireguard", "image": image,
                        "ports": [{"name": "wireguard", "containerPort": int(listen_port), "protocol": "UDP"}],
                        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"], "add": ["NET_ADMIN"]}},
                        "volumeMounts": [
                            {"name": "wg-config", "mountPath": "/etc/wireguard-tmpl", "readOnly": True},
                            {"name": "wg-keys", "mountPath": "/run/secrets/wireguard", "readOnly": True},
                            {"name": "wg-runtime", "mountPath": "/run/wireguard"},
                        ],
                        "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"cpu": "500m", "memory": "256Mi"}},
                    }],
                    "volumes": [
                        {"name": "wg-config", "configMap": {"name": f"{resource_name}-config"}},
                        {"name": "wg-keys", "secret": {"secretName": secret_name, "defaultMode": 0o400}},
                        {"name": "wg-runtime", "emptyDir": {"medium": "Memory", "sizeLimit": "16Mi"}},
                    ],
                },
            },
        },
    }


def _build_vpn_service_and_netpol(resource_name: str, namespace: str, labels: dict, listen_port: int, endpoint: str) -> tuple[dict, dict]:
    service = {
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": resource_name, "namespace": namespace, "labels": labels},
        "spec": {
            "type": "LoadBalancer", "selector": {"app.kubernetes.io/instance": resource_name},
            "ports": [{"name": "wireguard", "port": int(listen_port), "targetPort": int(listen_port), "protocol": "UDP"}],
        },
    }
    network_policy = {
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
        "metadata": {"name": f"{resource_name}-netpol", "namespace": namespace, "labels": labels},
        "spec": {
            "podSelector": {"matchLabels": {"app.kubernetes.io/instance": resource_name}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [
                {"ports": [{"protocol": "UDP", "port": int(listen_port)}]},
                {"from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": namespace}}}]},
            ],
            "egress": [
                {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": namespace}}}]},
                {"ports": [{"protocol": "UDP", "port": int(endpoint.rsplit(":", 1)[1])}]},
            ],
        },
    }
    return service, network_policy


def _build_vpn_secret_and_configmap(
    *,
    resource_name: str,
    namespace: str,
    labels: dict,
    secret_name: str,
    secret_store_name: str,
    vault_path: str,
    tun_net,
    proj_net,
    remotes: list,
    listen_port: int,
    mtu: int,
    persistent_keepalive: int,
    local_pk: str,
    peer_pk: str,
    endpoint: str,
) -> tuple[dict, dict]:
    hosts = list(tun_net.hosts())
    allowed_ips = ", ".join([f"{hosts[1]}/32"] + [str(n) for n in remotes])
    wg_template = "\n".join([
        "[Interface]", f"Address = {hosts[0]}/{tun_net.prefixlen}", f"ListenPort = {listen_port}",
        f"MTU = {mtu}", "PrivateKey = ${WG_PRIVATE_KEY}", "",
        "[Peer]", f"PublicKey = {peer_pk}", "PresharedKey = ${WG_PRESHARED_KEY}",
        f"Endpoint = {endpoint}", f"AllowedIPs = {allowed_ips}", f"PersistentKeepalive = {persistent_keepalive}", "",
    ])
    external_secret = {
        "apiVersion": "external-secrets.io/v1", "kind": "ExternalSecret",
        "metadata": {"name": secret_name, "namespace": namespace, "labels": labels},
        "spec": {
            "refreshInterval": "1h", "secretStoreRef": {"name": secret_store_name, "kind": "ClusterSecretStore"},
            "target": {"name": secret_name, "creationPolicy": "Owner"},
            "data": [
                {"secretKey": "private-key", "remoteRef": {"key": vault_path, "property": "private_key"}},
                {"secretKey": "preshared-key", "remoteRef": {"key": vault_path, "property": "preshared_key"}},
            ],
        },
    }
    config_map = {
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": f"{resource_name}-config", "namespace": namespace, "labels": labels},
        "data": {
            "wg0.conf.tmpl": wg_template, "local-public-key": local_pk,
            "local-key-fingerprint": key_fingerprint(local_pk), "peer-key-fingerprint": key_fingerprint(peer_pk),
            "project-cidr": str(proj_net), "remote-cidrs": ",".join(str(n) for n in remotes),
        },
    }
    return external_secret, config_map


def _validate_vpn_numeric_params(listen_port: int, mtu: int, persistent_keepalive: int, key_generation: int) -> None:
    if isinstance(listen_port, bool) or not (1024 <= int(listen_port) <= 65535):
        raise CloudVpnError(f"listen_port must be in 1024..65535, got {listen_port}")
    if isinstance(mtu, bool) or not (1280 <= int(mtu) <= 1420):
        raise CloudVpnError(f"mtu must be in 1280..1420, got {mtu}")
    if isinstance(persistent_keepalive, bool) or not (15 <= int(persistent_keepalive) <= 60):
        raise CloudVpnError(f"persistent_keepalive must be in 15..60s, got {persistent_keepalive}")
    if isinstance(key_generation, bool) or int(key_generation) < 1:
        raise CloudVpnError("key_generation must be >= 1")


def render_site_to_site_vpn(
    *,
    org: str,
    project: str,
    name: str,
    project_cidr: str,
    remote_cidrs: list[str],
    peer_public_key: str,
    peer_endpoint: str,
    local_public_key: str,
    tunnel_cidr: str = "169.254.250.0/30",
    listen_port: int = 51820,
    mtu: int = 1420,
    persistent_keepalive: int = 25,
    key_generation: int = 1,
    allow_default_route: bool = False,
    secret_store_name: str = "vault-backend",
    image: str = DEFAULT_IMAGE,
) -> list[dict]:
    """Compile a validated WireGuard site-to-site VPN tunnel into Kubernetes manifests."""
    org, project, name = validate_slug(org, "org"), validate_slug(project, "project"), validate_slug(name, "name")
    peer_pk, local_pk = validate_wg_public_key(peer_public_key, "peer_public_key"), validate_wg_public_key(local_public_key, "local_public_key")
    if peer_pk == local_pk:
        raise CloudVpnError("peer_public_key and local_public_key must be distinct")
    endpoint = validate_endpoint(peer_endpoint)
    proj_net, remotes, tun_net = validate_cidrs(
        project_cidr=project_cidr, remote_cidrs=remote_cidrs, tunnel_cidr=tunnel_cidr, allow_default_route=allow_default_route,
    )
    secret_store_name = validate_slug(secret_store_name, "secret_store_name")
    cv.validate_digest_image(image, label="VPN gateway image", error_cls=CloudVpnError)
    _validate_vpn_numeric_params(listen_port, mtu, persistent_keepalive, key_generation)
    namespace, resource_name = f"tenant-{org}-{project}", f"vpn-{name}"
    secret_name, vault_path = f"{resource_name}-keys", f"cloud/{org}/{project}/vpn/{name}/v{key_generation}"
    labels = {
        "app.kubernetes.io/name": "swirl-vpn-gateway", "app.kubernetes.io/instance": resource_name,
        "app.kubernetes.io/managed-by": "swirl-cloud-control-plane", "swirl.cloud/org": org,
        "swirl.cloud/project": project, "swirl.cloud/tunnel": name, "swirl.cloud/key-generation": f"v{key_generation}",
    }
    external_secret, config_map = _build_vpn_secret_and_configmap(
        resource_name=resource_name, namespace=namespace, labels=labels, secret_name=secret_name,
        secret_store_name=secret_store_name, vault_path=vault_path, tun_net=tun_net, proj_net=proj_net, remotes=remotes,
        listen_port=listen_port, mtu=mtu, persistent_keepalive=persistent_keepalive, local_pk=local_pk, peer_pk=peer_pk, endpoint=endpoint,
    )
    deployment = _build_vpn_deployment(
        resource_name=resource_name, namespace=namespace, labels=labels, key_generation=key_generation,
        local_pk=local_pk, image=image, listen_port=listen_port, secret_name=secret_name,
    )
    service, network_policy = _build_vpn_service_and_netpol(resource_name, namespace, labels, listen_port, endpoint)
    return [external_secret, config_map, deployment, service, network_policy]


def plan_key_rotation(
    *,
    org: str,
    project: str,
    name: str,
    current_generation: int,
    previous_local_public_key: str,
    new_local_public_key: str,
    peer_public_key: str,
    peer_endpoint: str,
    project_cidr: str,
    remote_cidrs: list[str],
    **kwargs,
) -> dict:
    """Plan an atomic WireGuard key rotation to key_generation + 1 without plaintext secrets."""
    prev_pk = validate_wg_public_key(previous_local_public_key, "previous_local_public_key")
    new_pk = validate_wg_public_key(new_local_public_key, "new_local_public_key")
    if prev_pk == new_pk:
        raise CloudVpnError("new_local_public_key must differ from previous_local_public_key")
    if isinstance(current_generation, bool) or int(current_generation) < 0:
        raise CloudVpnError("current_generation must be a non-negative integer")
    next_generation = int(current_generation) + 1
    manifests = render_site_to_site_vpn(
        org=org,
        project=project,
        name=name,
        project_cidr=project_cidr,
        remote_cidrs=remote_cidrs,
        peer_public_key=peer_public_key,
        peer_endpoint=peer_endpoint,
        local_public_key=new_pk,
        key_generation=next_generation,
        **kwargs,
    )
    return {
        "previous_generation": int(current_generation),
        "next_generation": next_generation,
        "previous_fingerprint": key_fingerprint(prev_pk),
        "new_fingerprint": key_fingerprint(new_pk),
        "vault_secret_path": f"cloud/{org}/{project}/vpn/{name}/v{next_generation}",
        "manifests": manifests,
    }
